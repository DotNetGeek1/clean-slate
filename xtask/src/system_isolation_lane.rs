//! `cargo xtask test-system-isolation` (#478, epic #476, M19): the hostile fixture program
//! (`hostile`, #477) refused on the default image. The kernel is built with no features and
//! boots the default desktop (`opt/clean-slate/desktop=q1`, the system's own manifest), with
//! the network fixture peer as the guest's only network. The lane types into the serial shell
//! (the native shell, row `0x5400`), which starts each program with the console alone.
//!
//! Two boots on one lane-owned disk:
//!
//! 1. **Attempts**: once the desktop has settled with no audit record lost, the shell resolves
//!    the fixture's name and the fixture must see that query (so the capture below is live).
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
//!    (#504).
//! 2. **Reboot**: QEMU is stopped without warning (a power cut: the serial shell's row has no
//!    power grant, and the default image has no test hook to click Shutdown with), and the
//!    same disk boots again. The audit service opens its ledger, and `ledger 0x5400:2 refused`
//!    must list the same rows, counts included.
//!
//! A step line that says `ALLOWED`, a memory attempt that is not ended by a fault, or a packet
//! for the hostile destination is a finding: the lane fails at once and names it.
//!
//! Every check prints the guest line it matched (`[ISO ] matched …`), so the transcript shows
//! what each step observed (#223).

use std::time::Duration;

use clean_slate_capability::ResourceClass;
use clean_slate_hostile::{Attempt, NETWORK_NAME, NETWORK_PEER, TAG};
use clean_slate_native_abi::spawn::SpawnGrants;
use clean_slate_network::fixture::FIXTURE_HOSTNAME;
use clean_slate_service_fixtures::native_programs::HOSTILE_PROGRAM;

use crate::m7_fixture::M7FixturePeer;
use crate::m7_guest_values::GuestValues;
use crate::system_boot::{ensure_data_disk, number, start_shell_fixture_peer};
use crate::system_desktop::{whole_line, GIVE_UP_LINES, SETTLED_TERMINAL_DESKTOP};
use crate::system_desktop_faults::Session;
use crate::system_shell::lines;
use crate::system_terminal_lane::{check_audit, config, launched_pid};
use crate::{workspace_root, XtaskError};

const LANE_TIMEOUT: Duration = Duration::from_secs(600);
const STEP_TIMEOUT: Duration = Duration::from_secs(60);
const ARTIFACTS: &str = "system-isolation";
const FIRST_LOG: &str = "system-isolation/serial-1.log";
const SECOND_LOG: &str = "system-isolation/serial-2.log";
/// Lines that fail the lane wherever they appear: init giving up on a row, a test hook (this
/// must be the default image), and the audit service failing.
const FORBIDDEN: [&str; 4] = [GIVE_UP_LINES[0], GIVE_UP_LINES[1], "[HOOK]", "[ADT ] FAIL"];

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
    }
}

/// `$?` in the native shell after the attempt: 0, or `128 + 14` for the page fault.
fn exit_status(end: End) -> u64 {
    match end {
        End::Refused => 0,
        End::Faulted => 128 + PAGE_FAULT,
    }
}

/// The newline-terminated lines of `segment`: a line still arriving does not count.
fn whole_lines(segment: &str) -> impl Iterator<Item = &str> {
    let end = segment.rfind('\n').map_or(0, |at| at + 1);
    lines(&segment[..end])
}

/// What `pid` wrote, as the serial console shows it: on the kernel console line
/// (`[IPC ] console pid=N: `, a program the serial shell started) or through the console
/// service (`[CON ] pid=N: `, the shell itself), trimmed on the right. Whole lines only.
fn guest_lines(segment: &str, pid: u64) -> Vec<&str> {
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
/// program only its own records).
fn foreign_losses(segment: &str, hostile: &[u64]) -> Vec<String> {
    whole_lines(segment)
        .filter_map(|line| line.find("[ADT ] lost ").map(|at| line[at..].trim_end()))
        .filter(|line| {
            let holder = crate::system_boot::field(line, "holder").and_then(|h| h.parse().ok());
            holder.is_none_or(|holder: u64| !hostile.contains(&holder))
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
const LEDGER_END: &str = "ledger-end";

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

fn boot(
    disk: &std::path::Path,
    peer: &M7FixturePeer,
    log: &'static str,
) -> Result<(Session, u64), XtaskError> {
    let mut session = Session::start(
        &[],
        config(disk, peer.port()),
        false,
        &FORBIDDEN,
        LANE_TIMEOUT,
        log,
    )?;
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
                assert!(matched.last().unwrap().ends_with("Faulted(14)"));
            }
            other => panic!("{other:?}"),
        }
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
            "[IPC ] console pid=7: [ADT ] lost first=300 missing=5 holder=17 prog=hostile",
            "[IPC ] console pid=7: [ADT ] lost first=1 missing=12",
        ]);
        assert_eq!(
            foreign_losses(&segment, &[17]),
            ["[ADT ] lost first=1 missing=12"]
        );
        assert_eq!(foreign_losses(&segment, &[]).len(), 2);
        assert!(foreign_losses("[IPC ] console pid=7: [ADT ] drained\n", &[]).is_empty());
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
}
