//! #826: the storage service faults in the middle of a save of the serial shell, in the first boot
//! of `test-system-shutdown`, on the hooks build (`kernel/src/service/system_test_hooks.rs`).
//!
//! The shell copies a longer file over an older one. Ctrl-E before it makes the real storage
//! service fault as it answers the copy's second write; Ctrl-F as it takes the copy's rename (#828:
//! the one request that puts the new bytes in the old file's place), which is then not carried
//! out. Each time init must start the service again, the kernel must say that
//! staged changes were lost, and `cp` must say `storage I/O error` and end with status 1, never 0.
//! The old file must be whole, also where something was committed since the copy's first write
//! (the hook counts the commits: the audit service makes some). The same `cp` again must work, and
//! the file it leaves must be there after the system was stopped and booted again.
//!
//! The audit service may have lost something too. Its next write is then refused, once, and it
//! ends and is started again, which can be after the shell is done. So a fault is over, and the
//! next step begins, only when it was started again in that case, and init says that every row
//! runs ([`check_rows`]).

use std::time::Duration;

use clean_slate_native_abi::status::STATUS_EIO;

use crate::system_boot::{field, number, AUDIT_SERVICE};
use crate::system_desktop::SETTLED_TERMINAL_DESKTOP;
use crate::system_ledger_lane::{console_lines, said};
use crate::system_shell::{kernel_lines, only_kernel_line};
use crate::system_terminal_lane::Lane;
use crate::XtaskError;

/// The restart's backoff (2 s, then 4 s) included.
const STEP_TIMEOUT: Duration = Duration::from_secs(60);
/// `STORAGE_SERVICE_ID`.
const STORAGE_SERVICE: u32 = 0x5100;
const COPY: &str = "cp crash-new crash-file";
/// How `wc` counts `crash-file`: the old text, 300 words, and the new, one word. A file that is
/// part old and part new counts as neither.
const OLD: [u64; 3] = [1, 300, 601];
const NEW: [u64; 3] = [1, 1, 1201];

/// One fault: the byte that asks for it, and what the hook calls it.
#[derive(Clone, Copy, Debug)]
struct Fault {
    byte: char,
    at: &'static str,
    writes: u64,
}

const FAULTS: [Fault; 2] = [
    Fault {
        byte: '\x05',
        at: "write",
        writes: 2,
    },
    Fault {
        byte: '\x06',
        at: "rename",
        writes: 3,
    },
];

fn says(segment: &str, shell: u64, text: &str) -> Result<(), String> {
    if said(segment, shell, text) {
        Ok(())
    } else {
        Err(format!(
            "the serial shell pid={shell} has not said {text:?}"
        ))
    }
}

/// The counts of `wc`'s line for `crash-file`. The command as it was typed can be on a line of the
/// shell's too, behind its prompt: it counts nothing.
fn counted(segment: &str, shell: u64) -> Result<[u64; 3], String> {
    console_lines(segment, shell)
        .filter_map(|line| line.strip_suffix(" crash-file"))
        .find_map(|line| {
            let words: Result<Vec<u64>, _> = line.split_whitespace().map(str::parse).collect();
            words.ok()?.try_into().ok()
        })
        .ok_or_else(|| "no count of crash-file yet".to_owned())
}

/// What `fault` must cause, in `segment` (the output since it was typed). Returns whether nothing
/// was committed since the copy's first write.
fn check_crash(segment: &str, shell: u64, fault: Fault, attempt: u32) -> Result<bool, String> {
    let armed = only_kernel_line(segment, "[HOOK] storage fault armed ")?;
    let pid = number(armed, "pid")?;
    if field(armed, "at") != Some(fault.at) || number(armed, "writes")? != fault.writes {
        return Err(format!("expected {fault:?}: {armed:?}"));
    }
    only_kernel_line(segment, &format!("[PROC] fault pid={pid} vector=14 "))?;
    let lost = only_kernel_line(segment, "[CAP ] object queue lost staged changes ")?;
    if number(lost, "clients")? == 0 {
        return Err(format!("no client lost anything: {lost:?}"));
    }
    let restart = format!("[SUP ] restart service={STORAGE_SERVICE} attempt={attempt}");
    if !segment.contains(&restart) {
        return Err(format!("init has not restarted storage ({restart:?})"));
    }
    let launch = only_kernel_line(
        segment,
        &format!("[SVC ] launch service={STORAGE_SERVICE} "),
    )?;
    if number(launch, "pid")? == pid {
        return Err(format!("the same instance: {launch:?}"));
    }
    says(segment, shell, "copied=1").map_err(|reason| {
        if says(segment, shell, "copied=0").is_ok() {
            "FALSE SUCCESS: cp ended with status 0 for a file that was lost".to_owned()
        } else {
            reason
        }
    })?;
    says(segment, shell, "nsh: cp: crash-new: storage I/O error")?;
    Ok(number(armed, "commits")? == 0)
}

/// Whether every row that ends because of a fault runs again. `before` is the output until the
/// fault was asked for, `segment` that since. A client that lost changes has a hook line; if it
/// is the audit service, it must have ended, since it will. Each row that ended must be ready
/// again, and init must have said so, and then that all rows run. The audit service may say that
/// its write was refused only when the crash explains it: it lost something, or the crash failed
/// a change that was in service. It ends then as well.
fn check_rows(before: &str, segment: &str) -> Result<(), String> {
    let lost = only_kernel_line(segment, "[CAP ] object queue lost staged changes ")?;
    let clients: Vec<u64> = kernel_lines(segment, "[HOOK] storage loss client=")
        .map(|line| number(line, "client"))
        .collect::<Result<_, _>>()?;
    if clients.len() as u64 != number(lost, "clients")? {
        return Err(format!("{lost:?}, but hook lines for {clients:?}"));
    }
    let audit = audit_pid(before)?;
    let refused = segment.contains(&audit_refused(audit));
    if refused
        && !clients.contains(&audit)
        && kernel_lines(segment, "[CAP ] object queue failed in-service=")
            .next()
            .is_none()
    {
        return Err(format!(
            "the audit service pid={audit} says its write was refused, but it lost nothing and no change in service failed"
        ));
    }
    for client in clients.into_iter().chain(refused.then_some(audit)) {
        let launched = format!("[SVC ] launch service={AUDIT_SERVICE} pid={client} ");
        let reaped = format!("[SVC ] reaped service={AUDIT_SERVICE} pid={client} ");
        if kernel_lines(before, &launched).next().is_some()
            && kernel_lines(segment, &reaped).next().is_none()
        {
            return Err(format!(
                "the audit service pid={client} was or will be refused and has not ended for it yet"
            ));
        }
    }
    let ended: Vec<&str> = kernel_lines(segment, "[SVC ] reaped service=").collect();
    if ended.is_empty() {
        return Err("no row has ended yet".to_owned());
    }
    for line in ended {
        let service = number(line, "service")?;
        // In this order after the line that it ended. Init can say that all rows run before it
        // knows that one ended, so that alone is not enough.
        let mut rest = segment.split_once(line).map_or("", |(_, rest)| rest);
        for next in [
            format!("[SVC ] ready service={service} "),
            format!("[INIT] service={service} ready gen="),
            SETTLED_TERMINAL_DESKTOP.to_owned(),
        ] {
            rest = rest
                .split_once(&next)
                .map(|(_, rest)| rest)
                .ok_or_else(|| format!("no {next:?} yet after {line:?}"))?;
        }
    }
    Ok(())
}

/// The line with which the audit service `pid` ends when its write is refused.
fn audit_refused(pid: u64) -> String {
    format!("console pid={pid}: [ADT ] FAIL store write status={STATUS_EIO:#x}")
}

/// The pid of the audit service's last launch.
fn audit_pid(transcript: &str) -> Result<u64, String> {
    let launch = format!("[SVC ] launch service={AUDIT_SERVICE} ");
    let line = kernel_lines(transcript, &launch).last();
    number(line.ok_or("the audit service has not launched")?, "pid")
}

/// The serial shell counts `crash-file`.
fn count(lane: &mut Lane, shell: u64) -> Result<[u64; 3], XtaskError> {
    lane.serial("count", "wc crash-file", &mut |segment| {
        counted(segment, shell).map(drop)
    })?;
    match counted(&lane.session.segment(), shell) {
        Ok(counts) => Ok(counts),
        Err(reason) => lane.session.fail(reason),
    }
}

fn expect(lane: &mut Lane, shell: u64, counts: [u64; 3], when: &str) -> Result<(), XtaskError> {
    let found = count(lane, shell)?;
    if found == counts {
        return Ok(());
    }
    lane.session.fail(format!(
        "{when}: crash-file counts {found:?}, not {counts:?}"
    ))
}

/// Both faults, in the first boot.
pub(crate) fn run(lane: &mut Lane, shell: u64) -> Result<(), XtaskError> {
    let o = "o ".repeat(50);
    let n = "n".repeat(200);
    for (name, command) in [
        ("old words", format!("set O='{o}'")),
        ("new word", format!("set N={n}")),
        (
            "old file",
            "echo -n \"$O$O$O$O$O$O\" > crash-old; echo >> crash-old".to_owned(),
        ),
        ("new file", "echo $N$N$N$N$N$N > crash-new".to_owned()),
    ] {
        let done = format!("{}=made", name.replace(' ', "-"));
        let typed = format!("{command}; echo {}=ma''de", name.replace(' ', "-"));
        lane.serial(name, &typed, &mut |segment| says(segment, shell, &done))?;
    }
    for (fault, attempt) in FAULTS.into_iter().zip(1..) {
        println!("\n[SSD ] step: storage faults at the copy's {}", fault.at);
        let ready = "cp crash-old crash-file; echo ready=$?";
        lane.serial("old copy", ready, &mut |segment| {
            says(segment, shell, "ready=0")
        })?;
        expect(lane, shell, OLD, "before the fault")?;
        let before = lane.session.transcript();
        let audit = match audit_pid(&before) {
            Ok(pid) => pid,
            Err(reason) => return lane.session.fail(reason),
        };
        lane.session.expect_failure(Some(audit_refused(audit)));
        let faulted = lane.session.offset();
        let typed = format!("{}{COPY}; echo copied=$?", fault.byte);
        let alone = lane.session_crash(&typed, shell, fault, attempt)?;
        expect(lane, shell, OLD, "after the fault")?;
        let again = format!("{COPY}; echo again=$?");
        lane.serial("the same copy", &again, &mut |segment| {
            says(segment, shell, "again=0")
        })?;
        expect(lane, shell, NEW, "after the second copy")?;
        lane.session.mark_at(faulted);
        lane.session
            .wait("every row runs again", STEP_TIMEOUT, &mut |segment| {
                check_rows(&before, segment)
            })?;
        lane.session.expect_failure(None);
        println!("\n[SSD ] cp said so; the old file is whole, committed meanwhile={}; the second cp is right", !alone);
    }
    Ok(())
}

/// After a stop and a boot: the last copy is there.
pub(crate) fn check_after_reboot(lane: &mut Lane, shell: u64) -> Result<(), XtaskError> {
    println!("\n[SSD ] step: the file the storage crashes did not take");
    expect(lane, shell, NEW, "after the reboot")
}

impl Lane {
    fn session_crash(
        &mut self,
        typed: &str,
        shell: u64,
        fault: Fault,
        attempt: u32,
    ) -> Result<bool, XtaskError> {
        self.session.type_serial(format!("{typed}\r").as_bytes())?;
        self.session
            .wait("storage fault in a copy", STEP_TIMEOUT, &mut |segment| {
                check_crash(segment, shell, fault, attempt)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CRASH: &str = "[CON ] pid=9: nsh$ cp crash-new crash-file; echo copied=$?\n\
        [HOOK] storage fault armed pid=4 at=write writes=2 commits=0 at-ms=9000\n\
        [PROC] fault pid=4 vector=14 error=0x14\n\
        [CAP ] object queue lost staged changes clients=1\n\
        [IPC ] console pid=1: [SUP ] restart service=20736 attempt=1\n\
        [SVC ] launch service=20736 pid=12 gen=2\n\
        [CON ] pid=9: nsh: cp: crash-new: storage I/O error\n\
        [CON ] pid=9: copied=1\n";

    #[test]
    fn a_crash_in_a_copy_needs_its_error_and_every_line_of_it() {
        assert_eq!(check_crash(CRASH, 9, FAULTS[0], 1), Ok(true));
        let committed = CRASH.replace("commits=0", "commits=1");
        assert_eq!(check_crash(&committed, 9, FAULTS[0], 1), Ok(false));
        assert!(check_crash(CRASH, 9, FAULTS[1], 1).is_err());
        assert!(check_crash(CRASH, 9, FAULTS[0], 2).is_err());
        for line in CRASH.lines().skip(1) {
            let without = CRASH.replace(line, "");
            assert!(check_crash(&without, 9, FAULTS[0], 1).is_err(), "{line}");
        }
        let success = CRASH.replace("copied=1", "copied=0");
        assert!(check_crash(&success, 9, FAULTS[0], 1)
            .unwrap_err()
            .contains("FALSE SUCCESS"));
    }

    const LAUNCHED: &str = "[SVC ] launch service=21760 pid=10 gen=1\n";

    /// The fault with the audit service marked as well, and what init logs of storage.
    fn marked() -> String {
        format!(
            "[HOOK] storage loss client=9\n\
             [HOOK] storage loss client=10\n\
             [CAP ] object queue lost staged changes clients=2\n\
             [SVC ] reaped service=20736 pid=4 residue=0\n\
             [SVC ] ready service=20736 pid=14 gen=2\n\
             [IPC ] console pid=1: [INIT] service=20736 ready gen=2\n\
             [IPC ] console pid=1: {SETTLED_TERMINAL_DESKTOP}\n\
             [CON ] pid=9: again=0\n"
        )
    }

    /// The audit service ends after the shell is done: until it runs again, nothing goes on. Init
    /// can say that all rows run just after it ended, as a guest run showed.
    #[test]
    fn a_fault_is_over_only_when_the_audit_service_it_ended_runs_again() {
        let mut segment = marked();
        let check = |segment: &str| check_rows(LAUNCHED, segment);
        assert!(check(&segment).unwrap_err().contains("has not ended"));
        let settled = format!("[IPC ] console pid=1: {SETTLED_TERMINAL_DESKTOP}\n");
        for (line, over) in [
            (format!("[IPC ] {}\n", audit_refused(10)).as_str(), false),
            ("[SVC ] reaped service=21760 pid=10 residue=0\n", false),
            (&settled, false),
            (
                "[IPC ] console pid=1: [SUP ] restart service=21760 attempt=1\n",
                false,
            ),
            ("[SVC ] launch service=21760 pid=15 gen=2\n", false),
            ("[SVC ] ready service=21760 pid=15 gen=2\n", false),
            (
                "[IPC ] console pid=1: [INIT] service=21760 ready gen=2\n",
                false,
            ),
            (&settled, true),
        ] {
            segment.push_str(line);
            assert_eq!(check(&segment).is_ok(), over, "{line}");
        }
        assert_eq!(audit_pid(&format!("{LAUNCHED}{segment}")), Ok(15));
    }

    /// Its refused write is explained by its own loss (the test above), by a change that the crash
    /// failed in service, or not at all.
    #[test]
    fn a_refused_write_of_the_audit_service_needs_its_reason() {
        let ended = format!(
            "[IPC ] {}\n\
             [SVC ] reaped service=21760 pid=10 residue=0\n\
             [SVC ] ready service=21760 pid=15 gen=2\n\
             [IPC ] console pid=1: [INIT] service=21760 ready gen=2\n\
             [IPC ] console pid=1: {SETTLED_TERMINAL_DESKTOP}\n",
            audit_refused(10)
        );
        let lost = marked() + &ended;
        assert_eq!(check_rows(LAUNCHED, &lost), Ok(()));
        let unexplained = lost
            .replace("[HOOK] storage loss client=10\n", "")
            .replace("clients=2", "clients=1");
        let refused = check_rows(LAUNCHED, &unexplained);
        assert!(refused.unwrap_err().contains("lost nothing"));
        let in_service = format!("[CAP ] object queue failed in-service=1\n{unexplained}");
        assert_eq!(check_rows(LAUNCHED, &in_service), Ok(()));
        let running = in_service.replace("[SVC ] reaped service=21760", "[X] 21760");
        assert!(check_rows(LAUNCHED, &running)
            .unwrap_err()
            .contains("has not ended"));
    }

    #[test]
    fn an_audit_service_that_lost_nothing_need_not_end() {
        let segment = marked()
            .replace("[HOOK] storage loss client=10\n", "")
            .replace("clients=2", "clients=1");
        assert_eq!(check_rows(LAUNCHED, &segment), Ok(()));
        // Every client counted must be named, and storage itself must run again.
        let unnamed = segment.replace("clients=1", "clients=2");
        assert!(check_rows(LAUNCHED, &unnamed).is_err());
        let down = segment.replace(SETTLED_TERMINAL_DESKTOP, "[INIT] settling");
        assert!(check_rows(LAUNCHED, &down).is_err());
    }

    #[test]
    fn the_count_is_of_the_file_and_tells_a_mixed_one() {
        let counts = |line: &str| counted(&format!("[CON ] pid=9: {line}\n"), 9);
        assert_eq!(counts("      1     300     601 crash-file"), Ok(OLD));
        assert_eq!(counts("      1       1    1201 crash-file"), Ok(NEW));
        assert_eq!(
            counts("      1      45     600 crash-file"),
            Ok([1, 45, 600])
        );
        assert!(counts("nsh$ wc crash-file").is_err());
        let typed = "$ wc crash-file\n[CON ] pid=9:       1     300     601 crash-file";
        assert_eq!(counts(typed), Ok(OLD), "after the typed command");
    }
}
