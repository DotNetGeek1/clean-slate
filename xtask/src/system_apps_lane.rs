//! `cargo xtask test-system-apps` (#449): installed apps on the system image's default desktop,
//! driven over QMP and COM1 on the hooks build (for its pointer lines), with
//! `opt/clean-slate/desktop=q1` on a modern-only VirtIO-GPU. One QEMU session on a lane-owned
//! disk, restarted once from the rail.
//!
//! Before the first boot the lane formats the disk on the host and puts two packages of the
//! `greeter` sample app (`programs/src/greeter.rs`, which no program table has and the kernel
//! image does not carry) in home: `greeter.csapp`, asking for the console, and
//! `netcheck.csapp`, asking for the console and the network client.
//!
//! 1. **Boot**: init settles with the shell's five launchable rows; the desktop shell lists the
//!    empty apps folder. The kernel image the lane booted holds none of the sample's text.
//! 2. **Install**: the serial shell (the native shell) runs `app install greeter.csapp --allow
//!    Console --sha256 <hash>`; it installs `greeter` as program 0x8000, and the audit service
//!    prints the kernel's install record by the shell (#561).
//! 3. **Rail start**: the pointer comes onto the rail, the shell lists the folder and shows
//!    one app; a click on its slot asks syscall 30 for a queued start (#578), which the kernel
//!    takes (`run greeter queued`) and starts under the desktop shell, with the console alone,
//!    while the shell goes on serving the compositor. The app greets, is refused the network,
//!    and exits 0; the shell reaps it. The audit service prints its refusal under the name its
//!    install record gave (`prog=greeter`, #594).
//! 4. **Ledger**: once the audit service has printed the app's refusal, `ledger` in the serial
//!    shell lists the app under the desktop shell's row by the name its install record gave
//!    (`desktop-shell > greeter`, #561).
//! 5. **Restart** from the rail. In the second boot the shell lists the app again, `app list`
//!    still shows it with its number and hash, `ledger` still names it (the audit service
//!    wrote its ledger at the stop), and a click starts it again.
//! 6. **Refusal**: `app install netcheck.csapp --allow Console --sha256 <hash>` installs it with
//!    the network client denied. A click on its slot queues a start the kernel then refuses
//!    (`grant-not-allowed`, audited as `grant-not-held` under the desktop shell, naming the app:
//!    `package=netcheck`, #594) and nothing starts.
//! 7. **Remove**: `app remove greeter`; the audit service prints the kernel's removal record,
//!    `app list` shows only `netcheck`, and the rail, listed again when the pointer comes back
//!    onto it, shows one app.
//!
//! The installed app opens no window: the loader starts console programs only.

use std::time::Duration;

use clean_slate_package::GrantId;
use clean_slate_programs::greeter::{GREETING, NETWORK_ALLOWED, NETWORK_REFUSED};
use clean_slate_ui::shell::RailPower;
use clean_slate_ui::QualityTier;

use crate::guest_reboot::KERNEL_BOOT_BANNER;
use crate::m10_desktop_visual::{center, rail_item};
use crate::package::greeter_package_named;
use crate::system_boot::{ensure_data_disk, number, start_shell_fixture_peer};
use crate::system_desktop::{whole_line, GIVE_UP_LINES};
use crate::system_desktop_faults::Session;
use crate::system_ledger_lane::{console_lines, said};
use crate::system_monitor_lane::check_boot;
use crate::system_packages::{check_app_record, package_sha256, seed_home_files};
use crate::system_shell::lines;
use crate::system_shutdown_lane::RESET_LINE;
use crate::system_terminal_lane::{config, launched_pid, Lane, HOOKS_FEATURE, START};
use crate::{kernel_artifact, workspace_root, XtaskError};

const LANE_TIMEOUT: Duration = Duration::from_secs(900);
const STEP_TIMEOUT: Duration = Duration::from_secs(60);
/// Every row gets a stop notice and up to two seconds; they all answer at once in practice.
const STOP_TIMEOUT: Duration = Duration::from_secs(120);
const ARTIFACTS: &str = "system-apps";
const SERIAL_LOG: &str = "system-apps/serial.log";
/// Lines that fail the lane wherever they appear: init giving up on a row, the shell losing
/// its launcher or the apps folder, a refused restart, the audit service failing or losing a
/// record (nothing in this lane floods the ring), and the sample getting the network.
///
/// Then the ways a rail start (#578, a queued start) can go wrong other than the one refusal
/// the lane expects, every one of which the kernel or the shell prints only then: the kernel
/// refusing or withdrawing a queued start, or having no timeout for it (`[SPWN] queued
/// start …`); a load the kernel abandoned, refused, timed out or failed (`[SPWN] package
/// load …`); a start that failed after its checks (`[SPWN] start failed`); and the shell's
/// start refused because another is still pending (`refused=would-block`). Only the desktop
/// shell starts programs in this lane, and one at a time.
const FORBIDDEN: [&str; 14] = [
    GIVE_UP_LINES[0],
    GIVE_UP_LINES[1],
    "[SHELL] launcher unavailable",
    "[SHELL] installed unavailable",
    "[INIT] system stop refused",
    "[SHELL] stop result=refused",
    "[ADT ] FAIL",
    "[ADT ] lost ",
    " uncounted-files n=",
    NETWORK_ALLOWED,
    "[SPWN] queued start ",
    "[SPWN] package load ",
    "[SPWN] start failed",
    " refused=would-block",
];

/// The serial shell's manifest row: it installs and removes.
const SHELL_ROW: u32 = 0x5400;
/// The desktop shell's manifest row: it starts installed apps from the rail.
const DESKTOP_SHELL_ROW: u32 = 0x5301;

/// The sample installed with the console it asks for.
const GREETER: &str = "greeter";
/// The sample installed with the network client it asks for denied.
const NETCHECK: &str = "netcheck";
/// Installed programs are numbered from 0x8000 (`PROGRAM_INSTALLED_MIN`) in install order, and
/// a number is never given again on a store.
const GREETER_PROGRAM: u16 = 0x8000;
const NETCHECK_PROGRAM: u16 = 0x8001;
/// The first rail slot after init's five launchable rows (`[SHELL] launcher listed=5`):
/// installed apps follow them in case-insensitive name order, `greeter` before `netcheck`.
const FIRST_INSTALLED_SLOT: usize = 5;
/// What the desktop shell names in its START: the console alone (`SpawnGrants::CONSOLE`).
const RAIL_GRANTS: &str = "grants=0x1";

/// `grants` as an install record's grant bits.
fn grant_bits(grants: &[GrantId]) -> u64 {
    grants.iter().fold(0, |bits, grant| bits | 1 << grant.id())
}

/// One package the lane puts in home: its app name, the grants it asks for and those
/// `app install` allows, its bytes, hash and version.
struct Sample {
    name: &'static str,
    program: u16,
    allowed: &'static [GrantId],
    bytes: Vec<u8>,
    sha256: String,
    version: String,
}

impl Sample {
    fn new(
        name: &'static str,
        program: u16,
        asks: &'static [GrantId],
        allowed: &'static [GrantId],
    ) -> Result<Self, XtaskError> {
        let bytes = greeter_package_named(name, asks)?;
        let sha256 = package_sha256(&bytes)?;
        let version = clean_slate_package::Package::parse(&bytes)
            .map_err(|error| XtaskError::Validation(format!("{name}: {error:?}")))?
            .version();
        Ok(Self {
            name,
            program,
            allowed,
            bytes,
            sha256,
            version: format!("{}.{}.{}", version.major, version.minor, version.patch),
        })
    }

    fn file_name(&self) -> String {
        format!("{}.csapp", self.name)
    }

    fn install_command(&self) -> String {
        format!(
            "app install {} --allow {} --sha256 {}",
            self.file_name(),
            grant_names(self.allowed),
            self.sha256
        )
    }

    /// `app install`'s last line for it.
    fn installed_line(&self) -> String {
        format!("installed {} as program {:#06x}", self.name, self.program)
    }

    /// `app list`'s first line for it.
    fn listed_line(&self) -> String {
        format!(
            "{} {} program {:#06x} sha256 {}",
            self.name,
            self.version,
            self.program,
            &self.sha256[..16]
        )
    }

    fn allow_bits(&self) -> u64 {
        grant_bits(self.allowed)
    }
}

const INSTALLED_PREFIX: &str = "[SHELL] installed listed=";

/// The desktop shell's latest `[SHELL] installed listed=N shown=M` line in `segment`.
fn latest_installed(segment: &str) -> Option<&str> {
    lines(segment)
        .filter_map(|line| line.find(INSTALLED_PREFIX).map(|at| line[at..].trim_end()))
        .last()
}

/// The desktop shell's latest listing in `segment` found `listed` installed apps, however
/// many it showed: a listing that ends before init has listed the rows shows none
/// (`desktop-shell/src/apps.rs`), and the shell prints its counts again only at its next
/// listing, not when the rows' listing ends.
fn check_listed(segment: &str, listed: usize) -> Result<(), String> {
    let want = format!("{INSTALLED_PREFIX}{listed} shown=");
    match latest_installed(segment) {
        Some(latest) if latest.starts_with(&want) => Ok(()),
        Some(latest) => Err(format!(
            "the shell's latest listing is {latest:?}, not {want:?}…"
        )),
        None => Err(format!("no {want:?}…")),
    }
}

/// `[SHELL] installed listed=N shown=M`: the desktop shell's latest listing of the apps folder
/// in `segment` found these counts. The shell prints the line only when the counts change, so
/// the latest one is what the rail shows now.
fn check_installed(segment: &str, listed: usize, shown: usize) -> Result<(), String> {
    let want = format!("{INSTALLED_PREFIX}{listed} shown={shown}");
    match latest_installed(segment) {
        Some(latest) if latest == want => Ok(()),
        Some(latest) => Err(format!(
            "the shell's latest listing is {latest:?}, not {want:?}"
        )),
        None => Err(format!("no {want:?}")),
    }
}

/// `text` on a kernel console line of `pid` (syscall 3: `[IPC ] console pid=P: text`).
fn app_said(segment: &str, pid: u64, text: &str) -> bool {
    let want = format!("[IPC ] console pid={pid}: {text}");
    lines(segment).any(|line| line.trim_end().ends_with(&want))
}

/// The desktop shell's whole lines that start with each of `wanted`, in that order (each
/// after the one before it).
fn shell_in_order(segment: &str, wanted: &[String]) -> Result<(), String> {
    let mut from = 0;
    for want in wanted {
        let rest = &segment[from..];
        let (at, _) = whole_line(rest, want).ok_or_else(|| {
            if segment.contains(want.as_str()) {
                format!("{want:?} came before the line it must follow")
            } else {
                format!("no {want:?}")
            }
        })?;
        from += at + want.len();
    }
    Ok(())
}

/// A rail click started installed app `name` (program `program`) under the desktop shell
/// `shell` with the console alone; it greeted, was refused the network, exited 0 and was reaped.
/// Returns its pid.
fn check_started(segment: &str, name: &str, program: u16, shell: u64) -> Result<u64, String> {
    let run = format!("[SHELL] run {name} pid=");
    // #578: the shell prints `queued` once the kernel took the start, and the pid only when a
    // later step of that start finds the app started.
    shell_in_order(
        segment,
        &[
            format!("[SHELL] rail run={name}"),
            format!("[SHELL] run {name} queued"),
            run.clone(),
        ],
    )?;
    let (_, rest) = whole_line(segment, &run).ok_or_else(|| format!("no {run:?}"))?;
    let pid: u64 = rest
        .trim()
        .parse()
        .map_err(|_| format!("{run:?} names no pid: {rest:?}"))?;
    let start = format!("[SPWN] start package={name} program={program} pid={pid} ");
    let (_, rest) = whole_line(segment, &start).ok_or_else(|| format!("no {start:?}"))?;
    let rest = format!(" {rest}");
    if number(&rest, "parent") != Ok(shell)
        || !rest.contains(&format!(" {RAIL_GRANTS} "))
        || !rest.trim_end().ends_with(" matches-manifest=1")
    {
        return Err(format!(
            "{name} pid={pid} was not started by the desktop shell pid={shell} with {RAIL_GRANTS} as its manifest asks: {rest:?}"
        ));
    }
    for text in [GREETING, NETWORK_REFUSED] {
        if !app_said(segment, pid, text) {
            return Err(format!("{name} pid={pid} has not said {text:?}"));
        }
    }
    let ended = format!("[SPWN] child pid={pid} ended Exited(0)");
    if !segment.contains(&ended) {
        return Err(format!("no {ended:?}"));
    }
    let reaped = format!("[SHELL] ended {name} pid={pid} exit=0");
    if !lines(segment).any(|line| line.trim_end().ends_with(&reaped)) {
        return Err(format!("no {reaped:?}"));
    }
    Ok(pid)
}

/// The audit service's record lines (`[ADT ] #S …`), from after the `#`.
fn audit_records(segment: &str) -> Vec<&str> {
    lines(segment)
        .filter_map(|line| line.split_once("[ADT ] #").map(|(_, rest)| rest.trim_end()))
        .collect()
}

/// A record line `[ADT ] #S {head}` with the line `[ADT ] #S {tag}` of the same record.
fn record_tagged(records: &[&str], head: &str, tag: &str) -> bool {
    records.iter().any(|record| {
        record.split_once(' ').is_some_and(|(sequence, rest)| {
            sequence.parse::<u64>().is_ok()
                && rest == tag
                && records
                    .iter()
                    .any(|other| *other == format!("{sequence} {head}"))
        })
    })
}

/// The audit service printed a refusal by installed app `name` running as `pid`:
/// `[ADT ] #S PID …` and its second line `[ADT ] #S prog=NAME` (#478), the app by the name its
/// install record gave (#594).
fn check_refusal_printed(segment: &str, pid: u64, name: &str) -> Result<(), String> {
    let records = audit_records(segment);
    let tag = format!("prog={name}");
    let found = records.iter().any(|record| {
        record.split_once(' ').is_some_and(|(sequence, rest)| {
            rest == tag
                && records
                    .iter()
                    .any(|other| other.starts_with(&format!("{sequence} {pid} ")))
        })
    });
    if found {
        Ok(())
    } else {
        Err(format!(
            "the audit service has not printed a refusal by pid={pid} {tag}"
        ))
    }
}

/// What the lane types after `ledger`, so the end of its listing is a line of its own.
const LEDGER_END: &str = "ledger-end";

/// The rows `ledger; echo ledger-end` printed in `segment` from the serial shell `shell`, once
/// the end line is there.
fn ledger_rows(segment: &str, shell: u64) -> Result<Vec<String>, String> {
    let said: Vec<&str> = console_lines(segment, shell).collect();
    let end = said
        .iter()
        .position(|line| *line == LEDGER_END)
        .ok_or_else(|| "waiting for `ledger` to finish".to_owned())?;
    let head = said[..end]
        .iter()
        .position(|line| line.trim_start().starts_with("APP "))
        .ok_or_else(|| format!("`ledger` printed no heading: {:?}", &said[..end]))?;
    Ok(said[head + 1..end]
        .iter()
        .map(|line| line.trim().to_owned())
        .collect())
}

/// `ledger` lists installed program `program` started by row `row` by its installed name, as
/// `ROW > NAME`, with at least one refusal.
fn check_ledger_names(rows: &[String], row: u32, program: u16, name: &str) -> Result<(), String> {
    let id = format!("{row:#x}:{program}");
    let line = rows
        .iter()
        .find(|line| line.split_whitespace().next() == Some(id.as_str()))
        .ok_or_else(|| format!("`ledger` lists no {id}: {rows:?}"))?;
    let named = format!(" > {name} ");
    let Some(at) = line.find(&named) else {
        return Err(format!("`ledger` does not name {id} `> {name}`: {line:?}"));
    };
    let counts: Vec<&str> = line[at + named.len()..]
        .split_whitespace()
        .take(3)
        .collect();
    match counts.as_slice() {
        [_, _, refused] if refused.parse::<u64>().is_ok_and(|n| n >= 1) => Ok(()),
        _ => Err(format!(
            "`ledger` shows no refusal for {id} ({name}): {line:?}"
        )),
    }
}

/// A rail click on installed app `name` (program `program`) was refused by the kernel because
/// its record does not allow a grant it asks for: the kernel's `grant-not-allowed` line, the
/// shell's `refused=` line, no start, and the audit service's `grant-not-held` record by the
/// desktop shell `shell` tagged with the program.
fn check_refused(segment: &str, name: &str, program: u16, shell: u64) -> Result<(), String> {
    // #578: the kernel takes the queued start and refuses it once it has read the record, so
    // the shell says `queued` first and the refusal at the start's next step.
    shell_in_order(
        segment,
        &[
            format!("[SHELL] rail run={name}"),
            format!("[SHELL] run {name} queued"),
            format!("[SHELL] run {name} refused=access-denied"),
        ],
    )?;
    let refused = format!("[SPWN] package refused parent={shell} package={name} ");
    let (_, rest) = whole_line(segment, &refused).ok_or_else(|| format!("no {refused:?}"))?;
    if !rest.starts_with("reason=grant-not-allowed ") {
        return Err(format!(
            "{name} was refused for another reason: {rest:?}, expected grant-not-allowed"
        ));
    }
    if segment.contains(&format!("[SPWN] start package={name} ")) {
        return Err(format!(
            "{name} was started although its record denies a grant"
        ));
    }
    // The kernel charges the refusal to the caller, with the app's row and program number in the
    // record's handle: the audit service prints the caller's `nogrant`
    // (`PolicyRefusal::GrantNotHeld`) on the process class, then the app by the name its
    // install record gave (#594).
    let head = format!("{shell} nogrant process");
    let tag = format!("package={name}");
    if record_tagged(&audit_records(segment), &head, &tag) {
        Ok(())
    } else {
        Err(format!(
            "the audit service has not printed the refusal of {name} (program {program}): no `[ADT ] #S {head}` with `[ADT ] #S {tag}`"
        ))
    }
}

/// The kernel image the lane booted holds none of the sample's text: the sample is only ever
/// a package.
fn check_kernel_image(image: &[u8]) -> Result<(), String> {
    for text in [GREETING, NETWORK_REFUSED, NETWORK_ALLOWED] {
        if image
            .windows(text.len())
            .any(|window| window == text.as_bytes())
        {
            return Err(format!("the kernel image holds the sample's {text:?}"));
        }
    }
    Ok(())
}

impl Lane {
    /// Moves the pointer onto rail slot `slot` and waits for `check` on the output from
    /// `since`, the transcript offset from before the serial command that changed the apps
    /// folder: the pointer coming onto the rail makes the shell list the folder, but a listing
    /// the shell already had pending (it lists at most once a second, and the pointer was on
    /// the rail for the click before) may run while the command is still writing, and the
    /// shell prints its counts only when they change, so the line can come before the move.
    /// No listing before `since` can count: it could not have seen the change.
    ///
    /// The pointer stops on the slot's centre, and the click that follows
    /// ([`Lane::rail_click`], at the centre) does not move it: the slot of an app the listing
    /// adds after the pointer arrived is hovered when the listing lands (#593), so the click
    /// starts it with no move.
    fn onto_rail(
        &mut self,
        slot: usize,
        since: usize,
        what: &str,
        check: &mut dyn FnMut(&str) -> Result<(), String>,
    ) -> Result<(), XtaskError> {
        let Some(item) = rail_item(QualityTier::Q1, slot) else {
            return self.session.fail(format!("the rail has no slot {slot}"));
        };
        self.move_to(center(item))?;
        self.session.mark_at(since);
        self.session.wait(what, STEP_TIMEOUT, check)
    }

    /// Types `command` into the serial shell and waits for `check`.
    fn shell(
        &mut self,
        what: &str,
        command: &str,
        check: &mut dyn FnMut(&str) -> Result<(), String>,
    ) -> Result<(), XtaskError> {
        self.session
            .type_serial(format!("{command}\r").as_bytes())?;
        self.session.wait(what, STEP_TIMEOUT, check)
    }

    /// `app install` of `sample` in the serial shell `shell`: it prints what it allowed and
    /// denied and the program number, and the audit service prints the kernel's install record.
    fn install(&mut self, shell: u64, sample: &Sample, denied: &str) -> Result<(), XtaskError> {
        let from = self.session.offset();
        let lines = [
            format!("allowed: {}", grant_names(sample.allowed)),
            format!("denied: {denied}"),
            sample.installed_line(),
        ];
        self.shell(
            sample.name,
            &sample.install_command(),
            &mut |segment| match lines.iter().find(|line| !said(segment, shell, line)) {
                Some(line) => Err(format!("the serial shell has not said {line:?}")),
                None => Ok(()),
            },
        )?;
        self.session.mark_at(from);
        self.session
            .wait("install record", STEP_TIMEOUT, &mut |segment| {
                check_app_record(
                    segment,
                    shell,
                    "install",
                    sample.program,
                    sample.allow_bits(),
                    &sample.sha256,
                    sample.name,
                )
            })?;
        println!(
            "\n[SAP ] the kernel's install record of {} by pid={shell} was printed",
            sample.name
        );
        Ok(())
    }
}

impl Lane {
    /// `ledger` in the serial shell `shell` must list `sample`'s program under the desktop
    /// shell's row by its installed name, with its refusal.
    fn ledger_names(&mut self, shell: u64, sample: &Sample) -> Result<(), XtaskError> {
        self.session
            .type_serial(format!("ledger; echo {LEDGER_END}\r").as_bytes())?;
        let rows = self.session.wait("ledger", STEP_TIMEOUT, &mut |segment| {
            ledger_rows(segment, shell)
        })?;
        if let Err(error) =
            check_ledger_names(&rows, DESKTOP_SHELL_ROW, sample.program, sample.name)
        {
            return self.session.fail(error);
        }
        println!(
            "\n[SAP ] ledger lists {DESKTOP_SHELL_ROW:#x}:{} as desktop-shell > {}",
            sample.program, sample.name
        );
        Ok(())
    }
}

/// The grants as `app install` names them (the package format's names, which are the
/// variants'), comma-separated.
fn grant_names(grants: &[GrantId]) -> String {
    let names: Vec<String> = grants.iter().map(|grant| format!("{grant:?}")).collect();
    names.join(",")
}

/// After the reset: the kernel booted again and the desktop settled, both after the banner.
fn check_second_boot(segment: &str) -> Result<(), String> {
    let banner = String::from_utf8_lossy(KERNEL_BOOT_BANNER);
    let Some(at) = segment.find(banner.as_ref()) else {
        return Err(format!("no second kernel banner {banner:?}"));
    };
    check_boot(&segment[at..]).map_err(|error| format!("the second boot: {error}"))
}

/// The output of the boot after the reset: from its kernel banner on; empty before it.
fn second_boot_output(segment: &str) -> &str {
    let banner = String::from_utf8_lossy(KERNEL_BOOT_BANNER);
    segment
        .find(banner.as_ref())
        .map_or("", |at| &segment[at..])
}

/// The rows' pids a boot's checks need: the serial shell's and the desktop shell's.
fn shells(segment: &str) -> Result<(u64, u64), String> {
    Ok((
        launched_pid(segment, SHELL_ROW)?,
        launched_pid(segment, DESKTOP_SHELL_ROW)?,
    ))
}

fn first_boot(lane: &mut Lane, greeter: &Sample) -> Result<(), XtaskError> {
    println!("[SAP ] step: boot");
    let (shell, desktop) = lane
        .session
        .wait("boot", STEP_TIMEOUT * 3, &mut |segment| {
            check_boot(segment)?;
            check_installed(segment, 0, 0)?;
            shells(segment)
        })?;
    let image = std::fs::read(kernel_artifact(false))?;
    if let Err(error) = check_kernel_image(&image) {
        return lane.session.fail(error);
    }
    println!("\n[SAP ] serial shell pid={shell}, desktop shell pid={desktop}; the kernel image holds no sample");

    println!("\n[SAP ] step: install {GREETER} from the serial shell");
    let since = lane.session.offset();
    lane.install(shell, greeter, "none")?;

    println!("\n[SAP ] step: start {GREETER} from the rail");
    lane.onto_rail(
        FIRST_INSTALLED_SLOT,
        since,
        "rail listing",
        &mut |segment| check_installed(segment, 1, 1),
    )?;
    let pid = lane.rail_click(FIRST_INSTALLED_SLOT, "greeter start", &mut |segment| {
        check_started(segment, GREETER, greeter.program, desktop)
    })?;
    println!("\n[SAP ] {GREETER} pid={pid} started from the rail, greeted, was refused the network and exited 0");
    lane.session
        .wait("refusal printed", STEP_TIMEOUT, &mut |segment| {
            check_refusal_printed(segment, pid, greeter.name)
        })?;

    println!("\n[SAP ] step: ledger names {GREETER}");
    lane.ledger_names(shell, greeter)
}

fn second_boot(lane: &mut Lane, greeter: &Sample, netcheck: &Sample) -> Result<(), XtaskError> {
    println!("\n[SAP ] step: restart from the rail");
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
    let reset_at = lane.session.offset();
    // The pointer is where the compositor of the new boot puts it.
    lane.pointer = START;
    let (shell, desktop) = lane
        .session
        .wait("second boot", STEP_TIMEOUT * 3, &mut |segment| {
            check_second_boot(segment)?;
            let boot = second_boot_output(segment);
            check_listed(boot, 1)?;
            shells(boot)
        })?;
    println!("\n[SAP ] second boot: serial shell pid={shell}, desktop shell pid={desktop}");

    println!("\n[SAP ] step: {GREETER} is still installed and starts from the rail");
    let listed = greeter.listed_line();
    lane.shell("app list", "app list", &mut |segment| {
        if said(segment, shell, &listed) {
            Ok(())
        } else {
            Err(format!("`app list` has not shown {listed:?}"))
        }
    })?;
    // The audit service wrote its ledger at the stop and loads it again: the name stays.
    lane.ledger_names(shell, greeter)?;
    // The rail must show the app before the click: the shell's latest count this boot.
    lane.onto_rail(
        FIRST_INSTALLED_SLOT,
        reset_at,
        "rail listing",
        &mut |segment| check_installed(second_boot_output(segment), 1, 1),
    )?;
    let pid = lane.rail_click(FIRST_INSTALLED_SLOT, "greeter start", &mut |segment| {
        check_started(segment, GREETER, greeter.program, desktop)
    })?;
    println!("\n[SAP ] {GREETER} pid={pid} started from the rail after the restart");

    println!("\n[SAP ] step: install {NETCHECK} with the network client denied");
    let since = lane.session.offset();
    lane.install(shell, netcheck, "NetworkClient")?;
    // Off the rail and back: the shell lists the folder when the pointer comes onto it.
    lane.move_to(START)?;
    lane.onto_rail(
        FIRST_INSTALLED_SLOT + 1,
        since,
        "rail listing",
        &mut |segment| check_installed(segment, 2, 2),
    )?;
    lane.rail_click(
        FIRST_INSTALLED_SLOT + 1,
        "netcheck refused",
        &mut |segment| check_refused(segment, NETCHECK, netcheck.program, desktop),
    )?;
    println!("\n[SAP ] the kernel refused {NETCHECK}: its record denies the network client");

    println!("\n[SAP ] step: remove {GREETER}");
    let from = lane.session.offset();
    lane.shell(
        "app remove",
        &format!("app remove {GREETER}"),
        &mut |segment| {
            if said(segment, shell, &format!("removed {GREETER}")) {
                Ok(())
            } else {
                Err(format!(
                    "the serial shell has not said \"removed {GREETER}\""
                ))
            }
        },
    )?;
    lane.session.mark_at(from);
    lane.session
        .wait("removal record", STEP_TIMEOUT, &mut |segment| {
            check_app_record(
                segment,
                shell,
                "remove",
                greeter.program,
                greeter.allow_bits(),
                &greeter.sha256,
                GREETER,
            )
        })?;
    let kept = netcheck.listed_line();
    let gone = greeter.listed_line();
    lane.shell("app list", "app list", &mut |segment| {
        if !said(segment, shell, &kept) {
            return Err(format!("`app list` has not shown {kept:?}"));
        }
        Ok(())
    })?;
    if console_lines(&lane.session.segment(), shell).any(|line| line.contains(&gone)) {
        return lane
            .session
            .fail(format!("`app list` still shows {gone:?} after the removal"));
    }
    lane.move_to(START)?;
    lane.onto_rail(FIRST_INSTALLED_SLOT, from, "rail listing", &mut |segment| {
        check_installed(segment, 1, 1)
    })?;
    println!("\n[SAP ] {GREETER} is gone from the store and the rail; {NETCHECK} stays");
    Ok(())
}

/// `cargo xtask test-system-apps`, on a fresh lane-owned disk.
pub(crate) fn run() -> Result<(), XtaskError> {
    let greeter = Sample::new(
        GREETER,
        GREETER_PROGRAM,
        &[GrantId::Console],
        &[GrantId::Console],
    )?;
    let netcheck = Sample::new(
        NETCHECK,
        NETCHECK_PROGRAM,
        &[GrantId::Console, GrantId::NetworkClient],
        &[GrantId::Console],
    )?;
    let disk = workspace_root()
        .join("target")
        .join(ARTIFACTS)
        .join("data.img");
    if disk.is_file() {
        std::fs::remove_file(&disk)?;
    }
    ensure_data_disk(&disk)?;
    seed_home_files(
        &disk,
        &[
            (greeter.file_name(), greeter.bytes.clone()),
            (netcheck.file_name(), netcheck.bytes.clone()),
        ],
    )?;
    let peer = start_shell_fixture_peer()?;
    let result = run_on(&disk, peer.port(), &greeter, &netcheck);
    peer.shutdown();
    result?;
    println!("[SAP ] test-system-apps PASS");
    Ok(())
}

fn run_on(
    disk: &std::path::Path,
    fixture_port: u16,
    greeter: &Sample,
    netcheck: &Sample,
) -> Result<(), XtaskError> {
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
    first_boot(&mut lane, greeter)?;
    second_boot(&mut lane, greeter, netcheck)?;
    lane.session.finish()?;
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

    const DSH: u64 = 9;
    const APP: u64 = 14;

    /// `text` with `from` replaced by `to`; the replacement must change something, so a test
    /// built on it never passes for want of a mutation.
    fn mutate(text: &str, from: &str, to: &str) -> String {
        assert!(text.contains(from), "{from:?} is not in {text:?}");
        text.replace(from, to)
    }

    /// A rail start as the guest prints it (test-system-apps, first boot).
    fn started() -> String {
        format!(
            "[IPC ] console pid={DSH}: [SHELL] installed listed=1 shown=1\n\
             [IPC ] console pid={DSH}: [SHELL] rail run=greeter\n\
             [IPC ] console pid={DSH}: [SHELL] run greeter queued\n\
             [SPWN] start package=greeter program=32768 pid={APP} parent={DSH} grants=0x1 matches-manifest=1\n\
             [IPC ] console pid={APP}: greeter: hello from an installed app\n\
             [IPC ] console pid={APP}: greeter: network refused\n\
             [IPC ] console pid={DSH}: [SHELL] run greeter pid={APP}\n\
             [PROC] exit pid={APP}\n\
             [SPWN] child pid={APP} ended Exited(0)\n\
             [IPC ] console pid={DSH}: [SHELL] ended greeter pid={APP} exit=0\n"
        )
    }

    #[test]
    fn a_rail_start_needs_the_console_alone_the_greeting_the_refusal_and_exit_0() {
        assert_eq!(
            check_started(&started(), GREETER, GREETER_PROGRAM, DSH),
            Ok(APP)
        );
        for (from, to) in [
            ("rail run=greeter", "rail run=netcheck"),
            ("run greeter pid=", "run greeter refused=x pid="),
            ("run greeter queued", "run greeter refused=would-block"),
            ("parent=9", "parent=6"),
            ("grants=0x1", "grants=0x3"),
            ("matches-manifest=1", "matches-manifest=0"),
            ("program=32768", "program=32769"),
            ("hello from an installed app", "hello"),
            ("network refused", "network allowed"),
            ("pid=14: greeter: network", "pid=15: greeter: network"),
            ("Exited(0)", "Exited(1)"),
            ("exit=0", "exit=1"),
        ] {
            let text = mutate(&started(), from, to);
            assert!(
                check_started(&text, GREETER, GREETER_PROGRAM, DSH).is_err(),
                "{from:?} -> {to:?}"
            );
        }
        // The desktop shell of another boot is not this one.
        assert!(check_started(&started(), GREETER, GREETER_PROGRAM, 5).is_err());
        // #578: the pid comes at a step after the queued start, never before it.
        let queued = format!("[IPC ] console pid={DSH}: [SHELL] run greeter queued\n");
        let late =
            mutate(&started(), &queued, "").replace("[PROC] exit", &format!("{queued}[PROC] exit"));
        assert!(check_started(&late, GREETER, GREETER_PROGRAM, DSH)
            .unwrap_err()
            .contains("came before"));
    }

    #[test]
    fn shell_lines_must_come_in_order() {
        let text = "[SHELL] a\n[SHELL] b\n[SHELL] c\n";
        let want = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            shell_in_order(text, &want(&["[SHELL] a", "[SHELL] c"])),
            Ok(())
        );
        assert!(shell_in_order(text, &want(&["[SHELL] c", "[SHELL] a"])).is_err());
        assert!(shell_in_order(text, &want(&["[SHELL] d"])).is_err());
        // A line still arriving does not count.
        assert!(shell_in_order("[SHELL] a", &want(&["[SHELL] a"])).is_err());
    }

    #[test]
    fn the_shell_listing_must_have_the_counts() {
        let line = "[IPC ] console pid=9: [SHELL] installed listed=2 shown=2\n";
        assert_eq!(check_installed(line, 2, 2), Ok(()));
        assert!(check_installed(line, 1, 1).is_err());
        assert!(check_installed(&mutate(line, "shown=2", "shown=1"), 2, 2).is_err());
        assert!(check_installed(
            "[IPC ] console pid=9: [SHELL] installed listed=2 shown=2",
            2,
            2
        )
        .is_ok());
        // Only the latest listing counts: the rail shows what it found.
        let shrunk = format!("{line}[IPC ] console pid=9: [SHELL] installed listed=1 shown=1\n");
        assert!(check_installed(&shrunk, 2, 2).is_err());
        assert_eq!(check_installed(&shrunk, 1, 1), Ok(()));
    }

    /// A local run under load: the second boot's first listing ended before init had listed
    /// the rows, so it showed none (`shown=0`), and nothing was printed when the rows' listing
    /// ended. The boot needs only the count listed; the rail must show the app (`shown=1`, the
    /// next listing, when the pointer comes onto the rail) before the click.
    #[test]
    fn a_boot_listing_before_the_rows_shows_none_until_the_next_listing() {
        let boot = "[IPC ] console pid=9: [SHELL] ready rail=88x800 surfaces=2 dock=none tier=Q1\n\
                    [IPC ] console pid=9: [SHELL] installed listed=1 shown=0\n\
                    [IPC ] console pid=9: [SHELL] launcher listed=5\n";
        assert_eq!(check_listed(boot, 1), Ok(()));
        assert!(check_listed(boot, 2).is_err());
        assert!(check_listed("[SHELL] launcher listed=5\n", 1).is_err());
        assert!(check_installed(boot, 1, 1).is_err());
        let visited = format!(
            "{boot}[IPC ] console pid=4: [INPT] pointer settled x=40 y=430\n\
             [IPC ] console pid=9: [SHELL] installed listed=1 shown=1\n"
        );
        assert_eq!(check_installed(&visited, 1, 1), Ok(()));
        // Only the boot after the banner counts.
        let banner = String::from_utf8_lossy(KERNEL_BOOT_BANNER);
        let first = "[IPC ] console pid=9: [SHELL] installed listed=1 shown=1\n";
        let both = format!("{first}{banner}\n{boot}");
        assert!(check_installed(second_boot_output(&both), 1, 1).is_err());
        assert_eq!(second_boot_output(first), "");
    }

    /// PR #591's first CI run: a listing the shell had pending since the click ran while
    /// `app install netcheck` was still writing, so its `listed=2` line came before the
    /// install's audit record and before the lane moved the pointer, and the listing the move
    /// caused found the same counts and printed nothing. The transcript from before the
    /// install command holds it; the one from the move, which the lane used to wait on, does not.
    #[test]
    fn a_listing_that_ran_during_the_install_counts_from_the_command_on() {
        let command = "[CON ] app install netcheck.csapp --allow Console --sha256 5bc5\n";
        let listed = "[IPC ] console pid=9: [SHELL] installed listed=2 shown=2\n";
        let record =
            "[IPC ] console pid=7: [ADT ] #210 6 install 32769 allow=0x2 sha=5bc5dde64f43343b\n\
                      [IPC ] console pid=7: [ADT ] #211 6 appname @0 netcheck\n";
        let moved = "[IPC ] console pid=4: [INPT] pointer settled x=40 y=494\n";
        let transcript = format!("{command}{listed}{record}{moved}");
        assert_eq!(check_installed(&transcript, 2, 2), Ok(()));
        let from_the_move = &transcript[command.len() + listed.len() + record.len()..];
        assert!(check_installed(from_the_move, 2, 2).is_err());
    }

    #[test]
    fn the_refusal_must_be_the_apps_and_tagged_with_its_program() {
        let printed = format!(
            "[IPC ] console pid=7: [ADT ] #216 {APP} invalid net\n\
             [IPC ] console pid=7: [ADT ] #216 prog=greeter\n"
        );
        assert_eq!(check_refusal_printed(&printed, APP, GREETER), Ok(()));
        assert!(check_refusal_printed(&printed, 15, GREETER).is_err());
        assert!(check_refusal_printed(&printed, APP, NETCHECK).is_err());
        // The tag of another record does not count.
        let other = mutate(&printed, "#216 prog=", "#217 prog=");
        assert!(check_refusal_printed(&other, APP, GREETER).is_err());
        // #594: by number, as before the audit service named installed programs, it fails.
        let numbered = mutate(&printed, "prog=greeter", "prog=32768");
        assert!(check_refusal_printed(&numbered, APP, GREETER).is_err());
        // A longer name that starts with it is another app.
        let longer = mutate(&printed, "prog=greeter", "prog=greeter2");
        assert!(check_refusal_printed(&longer, APP, GREETER).is_err());
    }

    /// `ledger; echo ledger-end` as the serial shell printed it.
    fn listed() -> String {
        [
            "APP      NAME             FILES   NET REFUSED  LAST SEEN",
            "0x5301:32768 desktop-shell > greeter     0     0       1  2026-12-04 12:23:05 UTC",
            "0x5400   nsh                  6     0       0  2026-12-04 12:23:03 UTC",
            "ledger-end",
        ]
        .iter()
        .map(|line| format!("[CON ] pid=6: {line}\n"))
        .collect()
    }

    #[test]
    fn ledger_must_name_the_installed_program_under_the_desktop_shell() {
        let rows = ledger_rows(&listed(), 6).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(
            check_ledger_names(&rows, DESKTOP_SHELL_ROW, GREETER_PROGRAM, GREETER),
            Ok(())
        );
        // Another shell's lines, and a listing that has not ended.
        assert!(ledger_rows(&listed(), 7).is_err());
        let unfinished = mutate(&listed(), "ledger-end", "ledger-");
        assert!(ledger_rows(&unfinished, 6).is_err());
        for (from, to) in [
            ("> greeter ", "> program 32768 "),
            ("0x5301:32768", "0x5400:32768"),
            ("0x5301:32768", "0x5301:32769"),
            ("0     0       1", "0     0       0"),
        ] {
            let rows = ledger_rows(&mutate(&listed(), from, to), 6).unwrap();
            assert!(
                check_ledger_names(&rows, DESKTOP_SHELL_ROW, GREETER_PROGRAM, GREETER).is_err(),
                "{from:?} -> {to:?}"
            );
        }
    }

    fn refused() -> String {
        format!(
            "[IPC ] console pid={DSH}: [SHELL] rail run=netcheck\n\
             [IPC ] console pid={DSH}: [SHELL] run netcheck queued\n\
             [SPWN] package refused parent={DSH} package=netcheck reason=grant-not-allowed detail=GrantNotAllowed {{ missing: 16, program: 32769 }}\n\
             [IPC ] console pid={DSH}: [SHELL] run netcheck refused=access-denied\n\
             [IPC ] console pid=8: [ADT ] #228 {DSH} nogrant process\n\
             [IPC ] console pid=8: [ADT ] #228 package=netcheck\n"
        )
    }

    #[test]
    fn a_denied_grant_is_refused_by_the_kernel_and_audited_under_the_desktop_shell() {
        assert_eq!(
            check_refused(&refused(), NETCHECK, NETCHECK_PROGRAM, DSH),
            Ok(())
        );
        for (from, to) in [
            ("rail run=netcheck", "rail run=greeter"),
            ("reason=grant-not-allowed", "reason=parent-lacks-grant"),
            ("refused=access-denied", "pid=20"),
            ("refused=access-denied", "refused=invalid-argument"),
            ("run netcheck queued", "run netcheck refused=would-block"),
            ("9 nogrant process", "9 invalid process"),
            ("#228 9 nogrant", "#228 10 nogrant"),
            // #594: the refusal must name the app, on the same record.
            ("#228 package=netcheck", "#228 package=32769"),
            ("#228 package=netcheck", "#228 package=greeter"),
            ("#228 package=netcheck", "#228 package=netcheck2"),
            ("#228 package=", "#229 package="),
        ] {
            let text = mutate(&refused(), from, to);
            assert!(
                check_refused(&text, NETCHECK, NETCHECK_PROGRAM, DSH).is_err(),
                "{from:?} -> {to:?}"
            );
        }
        let started = format!(
            "{}[SPWN] start package=netcheck program=32769 pid=20 parent={DSH} grants=0x1 matches-manifest=0\n",
            refused()
        );
        assert!(check_refused(&started, NETCHECK, NETCHECK_PROGRAM, DSH).is_err());
    }

    #[test]
    fn the_kernel_image_must_not_carry_the_sample() {
        assert_eq!(check_kernel_image(b"kernel bytes"), Ok(()));
        let mut image = b"kernel ".to_vec();
        image.extend_from_slice(GREETING.as_bytes());
        assert!(check_kernel_image(&image).is_err());
    }

    /// The lane types the grants and reads the lines the way the native shell does.
    #[test]
    fn the_samples_install_commands_and_lines_are_the_shells() {
        assert_eq!(
            grant_names(&[GrantId::Console, GrantId::NetworkClient]),
            ["Console", "NetworkClient"]
                .map(|name| {
                    let grant = clean_slate_nsh::app::grant_by_name(name).unwrap();
                    clean_slate_nsh::app::grant_name(grant)
                })
                .join(",")
        );
        assert_eq!(
            grant_bits(&[GrantId::Console]),
            clean_slate_nsh::app::grant_bit(GrantId::Console)
        );
        let sample = Sample {
            name: NETCHECK,
            program: NETCHECK_PROGRAM,
            allowed: &[GrantId::Console],
            bytes: Vec::new(),
            sha256: "ab".repeat(32),
            version: "0.0.1".to_owned(),
        };
        assert_eq!(
            sample.install_command(),
            format!(
                "app install netcheck.csapp --allow Console --sha256 {}",
                "ab".repeat(32)
            )
        );
        assert_eq!(
            sample.installed_line(),
            "installed netcheck as program 0x8001"
        );
        assert_eq!(
            sample.listed_line(),
            "netcheck 0.0.1 program 0x8001 sha256 abababababababab"
        );
        assert_eq!(sample.allow_bits(), 0x2);
    }
}
