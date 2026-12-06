//! `cargo xtask test-system-uncounted` (#656): the storage service's lost-repeats report
//! (#623, `OBJECT_SUBOP_REPORT_REPEATS_LOST`) in a booted image. The default image (no
//! desktop) on a lane-owned blank disk; the native serial shell, whose home folder is ledgered,
//! fills the storage service's access ledger (`store::access::AccessLedger`, 256 entries) with
//! entries that each hold one unreported repeat, so the next new entry must give one up and
//! lose its repeat; the service reports the loss with the request that caused it. The lane
//! then requires the audit service's `uncounted-files n=N` line charged to the storage
//! service, and `ledger` in the shell printing `(+N file accesses uncounted, app unknown)`
//! with N at least 1.
//!
//! **Why the loss is certain.** A full ledger gives up, in one pass, first an entry of an
//! object it saw deleted, then an entry with nothing left to report (`count == reported`),
//! then the one reported longest ago; only the last loses repeats. An entry's repeat is left
//! unreported when it comes within `REPEAT_REPORT_INTERVAL_MS` (10 s) of the entry's last
//! report, and stays so until the same (app, object, mode) is accessed again after that. The
//! shell makes, for each of [`FILES`] files in home, two entries that each hold one
//! unreported repeat and are never touched again: `echo>f;echo>f` is a create, a first write
//! and a repeat write; `cat f f` a first read and a repeat read (each pair inside one typed
//! line, well within 10 s). Nothing is deleted. So the entries holding a repeat only grow, one
//! per pair, and every first access while the ledger is full gives up an entry with nothing to
//! report (the boot's own entries, the files' creates) while one is left. With
//! `2 * FILES > ACCESS_LEDGER_CAPACITY`, the ledger is at last all entries holding a repeat,
//! and the next first access (a create or a first read) gives one up: its repeat is lost. The
//! first loss is reported at once, with that request (no report was tried before it); later
//! ones within 10 s wait for the interval. No sleep is needed anywhere: each line is typed
//! once the one before it printed its end marker.
//!
//! **Cost.** [`FILES`] files of one byte (`echo` with no words writes a newline) in home:
//! about three store commits each (the create, and each redirection's commit) in
//! [`WRITE_LINES`] typed lines, then [`READ_LINES`] lines of `cat`. The lane prints how long
//! the fill took.

use std::path::Path;
use std::time::{Duration, Instant};

use clean_slate_service_fixtures::STORAGE_SERVICE_ID;
use clean_slate_store::access::ACCESS_LEDGER_CAPACITY;

use crate::system_boot::{ensure_data_disk, start_shell_fixture_peer, system_vm_config};
use crate::system_desktop::GIVE_UP_LINES;
use crate::system_desktop_faults::Session;
use crate::system_ledger_lane::{console_lines, said};
use crate::system_shell::{check_native_boot, lines};
use crate::system_terminal_lane::launched_pid;
use crate::{workspace_root, XtaskError};

const ARTIFACTS: &str = "system-uncounted";
const SERIAL_LOG: &str = "system-uncounted/serial.log";
/// The boot, the fill and the ledger; the kernel build before it is not counted.
const LANE_TIMEOUT: Duration = Duration::from_secs(420);
const BOOT_TIMEOUT: Duration = Duration::from_secs(180);
const STEP_TIMEOUT: Duration = Duration::from_secs(60);
const FORBIDDEN: [&str; 2] = [GIVE_UP_LINES[0], GIVE_UP_LINES[1]];

/// Files the shell fills the ledger with: two entries holding a repeat each, more than the
/// ledger holds, with room for the boot's own entries to be given up first.
pub(crate) const FILES: usize = 140;
const _: () = assert!(2 * FILES > ACCESS_LEDGER_CAPACITY + 8);

/// Files per `echo` line and per `cat` line, so each typed line stays within the serial
/// console's line (`EDIT_CAPACITY`, 256 bytes with its `\r`).
const WRITES_PER_LINE: usize = 10;
const READS_PER_LINE: usize = 20;
const WRITE_LINES: usize = FILES.div_ceil(WRITES_PER_LINE);
const READ_LINES: usize = FILES.div_ceil(READS_PER_LINE);

/// How the audit service prints a lost-repeats record (`supervisor::audit_reader`).
const UNCOUNTED: &str = " uncounted-files n=";

fn file(index: usize) -> String {
    format!("f{}", index + 1)
}

/// Line `line` of the writes: for each of its files, a create and first write, then a
/// repeat write, then its end marker.
fn write_line(line: usize) -> String {
    let mut typed = String::new();
    for index in line * WRITES_PER_LINE..((line + 1) * WRITES_PER_LINE).min(FILES) {
        let name = file(index);
        typed.push_str(&format!("echo>{name};echo>{name};"));
    }
    typed.push_str(&format!("echo {}\r", write_end(line)));
    typed
}

fn write_end(line: usize) -> String {
    format!("uc-w{line}")
}

/// Line `line` of the reads: each of its files read twice in a row, then its end marker.
fn read_line(line: usize) -> String {
    let mut typed = String::from("cat");
    for index in line * READS_PER_LINE..((line + 1) * READS_PER_LINE).min(FILES) {
        let name = file(index);
        typed.push_str(&format!(" {name} {name}"));
    }
    typed.push_str(&format!("; echo {}\r", read_end(line)));
    typed
}

fn read_end(line: usize) -> String {
    format!("uc-r{line}")
}

/// The shell printed `end` with no error before it.
fn check_typed(segment: &str, shell: u64, end: &str) -> Result<(), String> {
    if let Some(error) = console_lines(segment, shell).find(|line| line.contains("nsh: ")) {
        return Err(format!("the shell refused a command: {error:?}"));
    }
    if said(segment, shell, end) {
        Ok(())
    } else {
        Err(format!("waiting for the shell's {end:?}"))
    }
}

/// The counts of every lost-repeats record the audit service drained that is charged to
/// `storage` (`[ADT ] #S <storage> uncounted-files n=N app=?`); an error for one charged to
/// any other process or not in that form.
fn uncounted(segment: &str, storage: u64) -> Result<Vec<u64>, String> {
    let mut counts = Vec::new();
    for line in lines(segment).filter(|line| line.contains(UNCOUNTED)) {
        let record = line
            .split_once("[ADT ] #")
            .map(|(_, record)| record)
            .ok_or_else(|| format!("a lost-repeats line not from the audit service: {line:?}"))?;
        let words: Vec<&str> = record.split_whitespace().collect();
        let count = match words.as_slice() {
            [_, pid, "uncounted-files", count, "app=?"] if *pid == storage.to_string() => count
                .strip_prefix("n=")
                .and_then(|count| count.parse::<u64>().ok()),
            _ => None,
        };
        match count {
            Some(count) if count >= 1 => counts.push(count),
            _ => {
                return Err(format!(
                    "a lost-repeats record not charged to the storage service pid={storage} \
                     with a count of at least 1: {line:?}"
                ))
            }
        }
    }
    Ok(counts)
}

/// The audit service drained at least one lost-repeats record of the storage service's.
fn check_uncounted(segment: &str, storage: u64) -> Result<Vec<u64>, String> {
    let counts = uncounted(segment, storage)?;
    if counts.is_empty() {
        Err(format!(
            "no {UNCOUNTED:?} record of the storage service pid={storage} yet"
        ))
    } else {
        Ok(counts)
    }
}

/// `ledger` printed `(+N file accesses uncounted, app unknown)` with N at least 1, then its end
/// marker: N.
fn check_ledger(segment: &str, shell: u64, end: &str) -> Result<u64, String> {
    check_typed(segment, shell, end)?;
    let mut found = None;
    for line in console_lines(segment, shell) {
        if line.contains("uncounted") {
            let count = line
                .trim_start()
                .strip_prefix("(+")
                .and_then(|rest| rest.strip_suffix(" file accesses uncounted, app unknown)"))
                .and_then(|count| count.parse::<u64>().ok());
            match count {
                Some(count) if count >= 1 => found = Some(count),
                _ => return Err(format!("ledger: an unexpected uncounted line {line:?}")),
            }
        }
    }
    found.ok_or_else(|| "ledger printed no `(+N file accesses uncounted, app unknown)`".to_owned())
}

fn run_on(disk: &Path, fixture_port: u16) -> Result<(), XtaskError> {
    let config = system_vm_config(disk.to_path_buf(), Some(fixture_port));
    let mut session = Session::start(&[], config, false, &FORBIDDEN, LANE_TIMEOUT, SERIAL_LOG)?;
    println!("[UNC ] step: boot");
    let (shell, storage) = session.wait("boot", BOOT_TIMEOUT, &mut |segment| {
        let (_, shell) = check_native_boot(segment)?;
        let storage = launched_pid(segment, STORAGE_SERVICE_ID.0)?;
        Ok((shell.pid, storage))
    })?;
    println!("\n[UNC ] shell pid={shell} storage pid={storage}");
    // The boot itself must not have lost any repeats: the loss is the fill's.
    let boot = session.transcript();
    if let Err(error) = uncounted(&boot, storage).and_then(|counts| match counts.as_slice() {
        [] => Ok(()),
        _ => Err(format!("repeats were lost before the fill: {counts:?}")),
    }) {
        return session.fail(error);
    }

    let fill = Instant::now();
    let from = session.offset();
    println!("\n[UNC ] step: {FILES} files, each written twice ({WRITE_LINES} lines)");
    for line in 0..WRITE_LINES {
        session.type_serial(write_line(line).as_bytes())?;
        let end = write_end(line);
        session.wait(&end, STEP_TIMEOUT, &mut |segment| {
            check_typed(segment, shell, &end)
        })?;
    }
    let written = fill.elapsed();
    println!("\n[UNC ] step: each file read twice ({READ_LINES} lines)");
    for line in 0..READ_LINES {
        session.type_serial(read_line(line).as_bytes())?;
        let end = read_end(line);
        session.wait(&end, STEP_TIMEOUT, &mut |segment| {
            check_typed(segment, shell, &end)
        })?;
    }
    let filled = fill.elapsed();
    println!(
        "\n[UNC ] fill took {:.1} s (writes {:.1} s, reads {:.1} s)",
        filled.as_secs_f64(),
        written.as_secs_f64(),
        (filled - written).as_secs_f64()
    );

    println!("\n[UNC ] step: the audit service drains the storage service's lost repeats");
    session.mark_at(from);
    let counts = session.wait("uncounted-files", STEP_TIMEOUT, &mut |segment| {
        check_uncounted(segment, storage)
    })?;
    println!("\n[UNC ] uncounted-files counts {counts:?}");

    println!("\n[UNC ] step: ledger");
    let end = "uc-ledger";
    session.type_serial(format!("ledger; echo {end}\r").as_bytes())?;
    let lost = session.wait("ledger", STEP_TIMEOUT, &mut |segment| {
        check_ledger(segment, shell, end)
    })?;
    println!("\n[UNC ] ledger: {lost} file accesses uncounted");
    // Every record the ledger counted was charged to the storage service.
    let all = session.transcript();
    if let Err(error) = uncounted(&all, storage) {
        return session.fail(error);
    }
    session.finish()?;
    Ok(())
}

/// `cargo xtask test-system-uncounted`, on a fresh lane-owned disk.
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
    println!("[UNC ] test-system-uncounted PASS");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The kernel's serial line discipline keeps 255 bytes of a line and the `\r` ending it
    /// (`EDIT_CAPACITY`).
    const SERIAL_LINE_MAX: usize = 256;

    fn con(pid: u64, text: &str) -> String {
        format!("[CON ] pid={pid}: {text}\n")
    }

    /// Every typed line fits the serial console's line, and together they name every file
    /// once per pass, each twice in a row.
    #[test]
    fn typed_lines_fit_the_serial_line_and_cover_every_file() {
        let mut written = Vec::new();
        for line in 0..WRITE_LINES {
            let typed = write_line(line);
            assert!(typed.len() <= SERIAL_LINE_MAX, "{typed:?}");
            assert!(typed.ends_with('\r') && typed.matches('\r').count() == 1);
            written.extend(
                typed
                    .split(';')
                    .filter_map(|command| command.strip_prefix("echo>"))
                    .map(str::to_owned),
            );
        }
        let twice: Vec<String> = (0..FILES).flat_map(|i| [file(i), file(i)]).collect();
        assert_eq!(written, twice);
        let mut read = Vec::new();
        for line in 0..READ_LINES {
            let typed = read_line(line);
            assert!(typed.len() <= SERIAL_LINE_MAX, "{typed:?}");
            let (cat, _) = typed.split_once(';').unwrap();
            read.extend(cat.split_whitespace().skip(1).map(str::to_owned));
        }
        assert_eq!(read, twice);
    }

    #[test]
    fn a_line_ends_at_its_marker_and_fails_on_a_shell_error() {
        let segment = con(9, "") + &con(9, "uc-w3");
        assert_eq!(check_typed(&segment, 9, "uc-w3"), Ok(()));
        // The echo of the typed line is not the shell's output, nor another line's marker.
        assert!(check_typed("echo uc-w3\n", 9, "uc-w3").is_err());
        assert!(check_typed(&con(9, "uc-w30"), 9, "uc-w3").is_err());
        assert!(check_typed(&con(8, "uc-w3"), 9, "uc-w3").is_err());
        let failed = con(9, "nsh: echo: f1: no space") + &con(9, "uc-w3");
        assert!(check_typed(&failed, 9, "uc-w3")
            .unwrap_err()
            .contains("refused"));
    }

    /// The audit line the lane needs, as `supervisor::audit_reader` prints it, charged to the
    /// storage service; one charged to anyone else fails.
    #[test]
    fn the_lost_repeats_line_must_be_the_storage_services() {
        let line = "[IPC ] console pid=7: [ADT ] #40 4 uncounted-files n=5 app=?\n";
        assert_eq!(check_uncounted(line, 4), Ok(vec![5]));
        assert!(check_uncounted(line, 5).is_err());
        assert!(check_uncounted("[IPC ] console pid=7: [ADT ] #40 4 read file 0x1\n", 4).is_err());
        let zero = "[IPC ] console pid=7: [ADT ] #40 4 uncounted-files n=0 app=?\n";
        assert!(check_uncounted(zero, 4).is_err());
        let forged = con(9, "x uncounted-files n=5 app=?");
        assert!(uncounted(&forged, 4).is_err());
    }

    /// The ledger's line is the one the shell prints (`nsh::ledger::format_repeats_lost`).
    #[test]
    fn the_ledger_line_is_the_shells() {
        let printed = clean_slate_nsh::ledger::format_repeats_lost(Ok(3)).unwrap();
        let segment = con(9, "nsh (0x5400)") + &con(9, printed.trim_end()) + &con(9, "uc-ledger");
        assert_eq!(check_ledger(&segment, 9, "uc-ledger"), Ok(3));
        // The shell's line when the count could not be asked for.
        let segment = con(9, "(file accesses uncounted: unknown)") + &con(9, "uc-ledger");
        assert!(check_ledger(&segment, 9, "uc-ledger").is_err());
        assert!(check_ledger(&con(9, "uc-ledger"), 9, "uc-ledger").is_err());
    }
}
