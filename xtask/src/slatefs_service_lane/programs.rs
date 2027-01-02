//! Q14 and Q14b (#550, P10e): today's programs read a SlateFS disk through the old (v1) protocol.
//!
//! The default image boots on a disk with a person's files and one installed app
//! (`slatefs_disks::programs_disk`), and the host types commands into the serial shell. The next one
//! is typed when the last one's answer ended with a prompt. The host then compares every answer with
//! what is on the disk, line by line, and the disk's files with those before the boot.
//!
//! COM1 is a loopback socket, as in `test-system-shell`. The host stops QEMU after the last answer.

use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};

use clean_slate_native_abi::object::OBJECT_STATUS_STORE_ERROR;
use clean_slate_package::GrantId;

use super::*;
use crate::m10_spawn::{app_files, asked_memory, bits, hash_of, installed};
use crate::package::greeter_package_named;
use crate::serial_input_lane::{accept_serial, MAX_RECEIVE_BYTES};
use crate::serial_port::lost_to;
use crate::slatefs_disks::{
    contents, programs_disk, Entry, ProgramsDisk, DOCUMENT, HOME_FILE, HOME_FOLDER,
};
use crate::system_shell::{check_native_boot, prompt_after, qemu_state, NATIVE_PROMPT};

const APP: &str = "greeter";
/// The first number an installed app gets (`PROGRAM_INSTALLED_MIN`).
const APP_PROGRAM: u16 = 0x8000;
/// What the app says: `programs/src/greeter.rs`.
const GREETING: &str = "greeter: hello from an installed app";
const NETWORK_REFUSED: &str = "greeter: network refused";
const LOADER_LINE: &str = "[SPWN] ";

pub(super) struct ProgramsCase {
    pub(super) id: &'static str,
    what: &'static str,
    /// Whether the apps folder's fixed ID names the folder.
    apps_alias: bool,
    log: &'static str,
}

pub(super) const CASES: [ProgramsCase; 2] = [
    ProgramsCase {
        id: "Q14",
        what:
            "the ordinary system image: the shell and the package loader read a served disk, and \
               touch, rm, mv, cp and > fail",
        apps_alias: true,
        log: "boot-programs.log",
    },
    ProgramsCase {
        id: "Q14b",
        what: "the same without the apps folder's alias: an app's start is a storage error, not \
               an unknown command",
        apps_alias: false,
        log: "boot-programs-no-apps.log",
    },
];

/// Removes the transcripts of an earlier run, so that none is taken for one of this run.
pub(super) fn remove_logs(folder: &Path) -> Result<(), XtaskError> {
    for case in &CASES {
        match fs::remove_file(folder.join(case.log)) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
            _ => {}
        }
    }
    Ok(())
}

/// A command and every line the shell must answer with.
#[derive(Clone, Debug)]
struct Step {
    command: String,
    answer: Vec<String>,
}

fn step(command: &str, answer: &str) -> Step {
    Step {
        command: command.to_owned(),
        answer: answer.lines().map(str::to_owned).collect(),
    }
}

fn steps(case: &ProgramsCase, app_list: &str) -> Vec<Step> {
    if !case.apps_alias {
        return vec![step(APP, "nsh: greeter: cannot start")];
    }
    let (file, text) = HOME_FILE;
    let (document, document_text) = DOCUMENT;
    let ls = format!(
        "{:>8}  {file}\n{:>8}  Documents/\n{:>8}  {HOME_FOLDER}/",
        text.len(),
        "-",
        "-"
    );
    let refused = "storage I/O error";
    vec![
        step("ls", &ls),
        step(&format!("cat {file}"), text),
        step(&format!("cat Documents/{document}"), document_text),
        step("app list", app_list),
        // Its greeting goes to the kernel's console, not through the shell.
        step(APP, ""),
        step("nosuch", "nsh: nosuch: command not found"),
        step(
            &format!("rm {file}"),
            &format!("nsh: rm: {file}: {refused}"),
        ),
        step(&format!("cat {file}"), text),
        step("touch new.txt", &format!("nsh: touch: new.txt: {refused}")),
        step("echo x > new.txt", &format!("nsh: new.txt: {refused}")),
        step(
            &format!("mv {file} moved.txt"),
            &format!("nsh: mv: {file}: {refused}"),
        ),
        // The shell names the file it copies, though it is the new one that cannot be made.
        step(
            &format!("cp {file} copy.txt"),
            &format!("nsh: cp: {file}: {refused}"),
        ),
        step("ls", &ls),
    ]
}

/// What `app list` says of `package`, whose record is version 0.0.0 (`m10_spawn::app_files`).
fn app_list(package: &[u8]) -> Result<String, XtaskError> {
    let memory = asked_memory(package)?;
    let hash = hash_of(package);
    let hash: String = hash[..8].iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(format!(
        "{APP} 0.0.0 program {APP_PROGRAM:#06x} sha256 {hash}\n  allowed: Console; denied: none\n  \
         memory: heap {} pages ({} KiB), stack {} pages ({} KiB)",
        memory.heap_pages,
        memory.heap_pages * 4,
        memory.stack_pages,
        memory.stack_pages * 4
    ))
}

pub(super) fn run(
    title: &str,
    case: &ProgramsCase,
    folder: &Path,
    disk: &Path,
) -> Result<(), XtaskError> {
    println!("{title}: {}", case.what);
    let package = greeter_package_named(APP, &[GrantId::Console])?;
    let steps = steps(case, &app_list(&package)?);
    let memory = asked_memory(&package)?;
    let mut app = installed(APP, APP_PROGRAM, package, bits(&[GrantId::Console]));
    app.memory = Some(memory);
    let ProgramsDisk { bytes, roots } =
        programs_disk(&app_files(&app)?, case.apps_alias).map_err(XtaskError::Validation)?;
    fs::write(disk, &bytes)?;
    let before = look(bytes, &roots).map_err(XtaskError::Validation)?;

    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    let peer = start_fixture_peer()?;
    let config = VmLaunchConfig {
        serial_tcp_port: Some(listener.local_addr()?.port()),
        ..system_vm_config(disk.to_path_buf(), Some(peer.port()))
    };
    let mut vm = prepare_vm(false, false, &[], config)?;
    announce_qemu_version(&vm.qemu);
    let started = Instant::now();
    let talk = converse(&mut vm.qemu, &listener, &steps);
    let took = started.elapsed();
    peer.shutdown();
    let (talk, port_failed) = talk?;
    let transcript = folder.join(case.log);
    fs::write(&transcript, &talk.serial)?;
    let after = look(fs::read(disk)?, &roots);
    let figures = with_port(judge(case, &steps, &talk, &before, &after), port_failed)
        .map_err(|failure| failed(title, &failure, &transcript))?;
    println!(
        "{title} PASS in {took:?}: {} commands, {figures:?}",
        steps.len()
    );
    Ok(())
}

/// The disk's scrub and its files.
type Look = (ScrubFigures, Vec<Entry>);

fn look(bytes: Vec<u8>, roots: &[u64]) -> Result<Look, String> {
    Ok((scrub(bytes.clone())?, contents(bytes, roots)?))
}

/// The serial text, and where it ended when each command was typed.
struct Talk {
    serial: String,
    typed: Vec<usize>,
}

/// Runs QEMU and types the commands ([`type_until_end`]), for [`BOOT_TIMEOUT`] at most. Also says
/// how the serial port failed, if it did before the host stopped QEMU.
fn converse(
    qemu: &mut Command,
    listener: &TcpListener,
    steps: &[Step],
) -> Result<(Talk, Option<String>), XtaskError> {
    let deadline = Instant::now() + BOOT_TIMEOUT;
    qemu.stdin(Stdio::null()).stdout(Stdio::null());
    let mut child = ReapOnDrop(qemu.spawn()?);
    let stream = accept_serial(listener, &mut child, deadline)?;
    let mut writer = stream.writer()?;
    let (sender, events) = mpsc::channel();
    let reader = spawn_output_reader(stream, false, sender);
    let mut talk = Talk {
        serial: String::new(),
        typed: Vec::new(),
    };
    let failed = match type_until_end(&events, &mut writer, steps, deadline, &mut talk) {
        Some(error) => Some(format!(
            "reading the serial port failed ({error}); QEMU {}",
            qemu_state(&mut child)?
        )),
        None => None,
    };
    child.kill()?;
    child.wait()?;
    join_output_reader(reader);
    for event in events.try_iter() {
        match event {
            // The host ended QEMU, or it ended by itself once the typing was over: not told apart
            // here. What the reset lost was not read in time, so it is not added.
            OutputEvent::ReadError(error) => eprintln!("the serial port: {error}"),
            event => drop(take(event, deadline, &mut talk.serial)),
        }
    }
    Ok((talk, failed))
}

/// `judged`, which a serial port that `failed` breaks whatever it is: QEMU was to run on.
fn with_port<T>(judged: Result<T, GateFailure>, failed: Option<String>) -> Result<T, GateFailure> {
    let Some(failed) = failed else {
        return judged;
    };
    let (mut broken, missing) = match judged {
        Ok(_) => (Vec::new(), Vec::new()),
        Err(GateFailure::NoVerdict { missing }) => (Vec::new(), missing),
        Err(GateFailure::RuleFailed { broken, missing }) => (broken, missing),
    };
    broken.push(failed);
    Err(GateFailure::RuleFailed { broken, missing })
}

/// Types each command once the system, or the command before it, is done. Ends after the last answer,
/// at `deadline`, or when the serial port gives nothing more; [`judge`] says what is missing. Or when
/// the port fails: the error is returned, and what a reset lost is in `talk` for [`judge`].
fn type_until_end(
    events: &mpsc::Receiver<OutputEvent>,
    writer: &mut impl Write,
    steps: &[Step],
    deadline: Instant,
    talk: &mut Talk,
) -> Option<std::io::Error> {
    let mut scanned = 0;
    loop {
        // Only an answer whose prompt is in the new output can have become whole.
        let last = match talk.typed.len() {
            0 => SYSTEM_IDLE,
            _ => NATIVE_PROMPT,
        };
        let from = rescan_from(&talk.serial, scanned, last.len());
        scanned = talk.serial.len();
        let mut ready = talk.serial[from..].contains(last);
        if let Some(at) = talk.typed.last() {
            let step = &steps[talk.typed.len() - 1];
            ready = ready && answer(&talk.serial[*at..], step).is_some();
        }
        let next = steps.get(talk.typed.len());
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || ready && next.is_none() {
            return None;
        }
        if let Some(next) = next.filter(|_| ready) {
            talk.typed.push(talk.serial.len());
            if let Err(error) = writer.write_all(format!("{}\r", next.command).as_bytes()) {
                eprintln!(
                    "the serial port took not all of {:?}: {error}",
                    next.command
                );
                return None;
            }
        }
        let Ok(event) = events.recv_timeout(left) else {
            return None;
        };
        if let Some(error) = take(event, deadline, &mut talk.serial) {
            return Some(error);
        }
        // And what is queued behind it, as the reader may hand over a byte at a time; but not for
        // ever, if the guest never stops printing.
        while talk.serial.len() - scanned < MAX_RECEIVE_BYTES && Instant::now() < deadline {
            let Ok(event) = events.try_recv() else {
                break;
            };
            if let Some(error) = take(event, deadline, &mut talk.serial) {
                return Some(error);
            }
        }
    }
}

/// Adds the output that was read before `deadline`. Returns the error the serial port ended with,
/// with the output added that a reset lost: it can complete nothing, as the boot has failed.
fn take(event: OutputEvent, deadline: Instant, serial: &mut String) -> Option<std::io::Error> {
    match event {
        OutputEvent::Chunk(chunk) if chunk.received_at < deadline => push_echoed(&chunk, serial),
        OutputEvent::ReadError(error) => {
            serial.push_str(&String::from_utf8_lossy(
                lost_to(&error).unwrap_or_default(),
            ));
            return Some(error);
        }
        OutputEvent::Chunk(_) | OutputEvent::Finished | OutputEvent::DriverWake => {}
    }
    None
}

/// What was printed between the echo of `step`'s command and the next prompt, once that is there.
fn answer<'a>(segment: &'a str, step: &Step) -> Option<&'a str> {
    let echo = segment.find(&step.command)?;
    let from = echo + segment[echo..].find('\n')? + 1;
    let end = prompt_after(segment, from)?;
    let prompt = segment[..end].rfind('\n').map_or(from, |at| at + 1);
    Some(&segment[from..prompt])
}

fn judge(
    case: &ProgramsCase,
    steps: &[Step],
    talk: &Talk,
    before: &Look,
    after: &Result<Look, String>,
) -> Result<ScrubFigures, GateFailure> {
    let Talk { serial, typed } = talk;
    let booted = &serial[..typed.first().copied().unwrap_or(serial.len())];
    let answers: Vec<&str> = typed
        .iter()
        .zip(steps)
        .map_while(|(at, step)| answer(&serial[*at..], step))
        .collect();
    let whole = answers.len() == steps.len();
    // Of a boot that was cut off the last line may be half there, and says nothing.
    let lines_end = serial.rfind('\n').map_or(0, |at| at + 1);
    let mut boot = Boot {
        expect: Expect::Served,
        serial: if whole { serial } else { &serial[..lines_end] },
        whole,
        found: Findings::default(),
    };
    if typed.is_empty() {
        boot.found.missing(format!("{SYSTEM_IDLE:?}"));
    } else if let Some(step) = steps.get(answers.len()) {
        boot.found
            .missing(format!("the end of the answer to {:?}", step.command));
    }
    check_settled(&mut boot);
    // One storage instance and one boot epoch, nothing refused or closed, and no other report.
    check_epochs(before.0.boot_epoch + 1, &mut boot);
    boot.check_reason();
    boot.exact_lines(REPORT_LINE, 1);
    boot.exact_lines(TOO_FAST_LINE, 0);

    if !typed.is_empty() {
        match check_native_boot(booted) {
            Ok((_, shell)) => {
                let said = format!("[CON ] pid={}: ", shell.pid);
                for (step, text) in steps.iter().zip(&answers) {
                    let lines: Vec<&str> = kernel_lines(text, &said)
                        .map(|line| &line[said.len()..])
                        .collect();
                    boot.found.require(lines == step.answer, || {
                        let Step { command, answer } = step;
                        format!("{command:?} was answered {lines:?}, not {answer:?}")
                    });
                }
                check_loader(case, shell.pid, &mut boot);
            }
            Err(why) => boot.found.broken(format!("the serial shell: {why}")),
        }
    }

    let figures = match after {
        Err(why) => {
            boot.found.broken(format!("the disk is not sound: {why}"));
            None
        }
        Ok((figures, files)) => {
            // The boot epoch is the only thing a boot of readers writes, in one commit.
            let wanted = ScrubFigures {
                generation: before.0.generation + 1,
                boot_epoch: before.0.boot_epoch + 1,
                ..*figures
            };
            let whole = boot.whole;
            boot.found.require(*figures == wanted || !whole, || {
                format!(
                    "not one commit and one boot epoch after {:?}: {figures:?}",
                    before.0
                )
            });
            boot.found
                .require(figures.orphans == 0 && figures.redundant || !whole, || {
                    format!("a file to clean up, or a selector copy lost: {figures:?}")
                });
            boot.found.require(*files == before.1, || {
                let names = |files: &[Entry]| -> Vec<String> {
                    files.iter().map(|(name, _)| name.clone()).collect()
                };
                format!(
                    "the files are not those of before: {:?}, then {:?}",
                    names(&before.1),
                    names(files)
                )
            });
            Some(*figures)
        }
    };
    boot.found.finish(figures)
}

/// The kernel's loader started the app once with its manifest's grant alone, and the app said its
/// lines and ended; or without the alias it failed for storage. It said nothing else.
fn check_loader(case: &ProgramsCase, shell: u64, boot: &mut Boot<'_>) {
    if !case.apps_alias {
        let failed = format!(
            "{LOADER_LINE}package load failed parent={shell} package={APP} \
             reason=StorageFailed({OBJECT_STATUS_STORE_ERROR})"
        );
        for line in boot.exact_lines(LOADER_LINE, 1) {
            boot.found
                .require(line == failed, || format!("not {failed:?}: {line}"));
        }
        return;
    }
    let lines = boot.exact_lines(LOADER_LINE, 2);
    let [start, end] = lines.as_slice() else {
        return;
    };
    let pid = field(start, "pid=").unwrap_or(0);
    let wanted = [
        format!(
            "{LOADER_LINE}start package={APP} program={APP_PROGRAM} pid={pid} parent={shell} \
             grants=0x1 matches-manifest=1"
        ),
        format!("{LOADER_LINE}child pid={pid} ended Exited(0)"),
    ];
    boot.found
        .require([start, end] == [&wanted[0], &wanted[1]], || {
            format!("not {wanted:?}: {lines:?}")
        });
    for text in [GREETING, NETWORK_REFUSED] {
        let line = format!("[IPC ] console pid={pid}: {text}");
        let said = kernel_lines(boot.serial, &line).any(|said| said == line);
        boot.found
            .require(said, || format!("{APP} pid={pid} has not said {text:?}"));
    }
}

#[cfg(test)]
mod tests {
    use crate::serial_port::test_support::reset_port;
    use crate::system_shell::expected_native_authority;
    use crate::OutputChunk;

    use super::*;

    /// The lines the verdict needs of a boot before anything is typed, as the image printed them.
    fn booted() -> String {
        let mut text = format!(
            "[KERN] serial console input on vector=50\n[KERN] boot profile=base\n\
             [KERN] init launched pid=1 slot=0 declared-services=5\n\
             [IPC ] console pid=1: [INIT] boot profile=base\n\
             [SVC ] launch service=20736 pid=2 gen=1\n\
             [CAP ] storage boot epoch reported holder=2 epoch=1\n\
             [STOR] service report 9: SlateFS volume serving, boot epoch=1 resumed=0\n\
             [SVC ] ready service=20736 pid=2 gen=1 block-write-requests=5\n{}\n\
             [SVC ] launch service=21504 pid=5 gen=1\n\
             [IPC ] console pid=5: [NSH ] start pid=5\n\
             [SVC ] ready service=21504 pid=5 gen=1 source=live-instance kernel-observed \
             block-write-requests=0 service-reported detail=0x0\n\
             [IPC ] console pid=5: [NSH ] ready home=on\n\
             [IPC ] console pid=1: [INIT] service=21504 ready gen=1\n[CON ] pid=5: $ \n",
            expected_native_authority(5)
        );
        for gen in 1..=AUDIT_LAUNCHES {
            text += &format!(
                "{AUDIT_LAUNCH}pid=6 gen={gen}\n\
                 [IPC ] console pid=6: {AUDIT_FAILED}0xfffffffffffffffb\n"
            );
        }
        text + &format!(
            "[IPC ] console pid=1: {AUDIT_GIVEN_UP}\n\
             [IPC ] console pid=1: {SYSTEM_SETTLED}{SYSTEM_SETTLED_FIELDS}\n\
             {SYSTEM_IDLE}1 waited with only a watch deadline\n"
        )
    }

    /// A good boot of `case`.
    fn good(case: &ProgramsCase) -> (Vec<Step>, Talk) {
        let steps = steps(case, "greeter 0.0.0\n  allowed: Console");
        let mut serial = booted();
        let mut typed = Vec::new();
        for step in &steps {
            typed.push(serial.len());
            serial += &format!("[CON ] {}\n", step.command);
            if step.command == APP {
                serial += &match case.apps_alias {
                    true => format!(
                        "[SPWN] start package=greeter program=32768 pid=10 parent=5 grants=0x1 \
                         matches-manifest=1\n\
                         [IPC ] console pid=10: {GREETING}\n\
                         [IPC ] console pid=10: {NETWORK_REFUSED}\n\
                         [SPWN] child pid=10 ended Exited(0)\n"
                    ),
                    false => "[SPWN] package load failed parent=5 package=greeter \
                              reason=StorageFailed(2)\n"
                        .to_owned(),
                };
            }
            for line in &step.answer {
                serial += &format!("[CON ] pid=5: {line}\n");
            }
            serial += "[CON ] pid=5: $ ";
        }
        (steps, Talk { serial, typed })
    }

    fn disk(epoch: u64, file: &str) -> Look {
        let figures = ScrubFigures {
            generation: 2 + epoch,
            boot_epoch: epoch,
            used_pages: 12,
            free_pages: 16351,
            outcome_records: 0,
            orphans: 0,
            redundant: true,
        };
        (figures, vec![("/a".to_owned(), Some(file.into()))])
    }

    fn verdict(
        case: &ProgramsCase,
        steps: &[Step],
        talk: &Talk,
        after: Look,
    ) -> Result<ScrubFigures, GateFailure> {
        judge(case, steps, talk, &disk(0, "text"), &Ok(after))
    }

    /// Exactly one rule failed, nothing is missing, and the rule's text has `says`.
    fn breaks_only(result: Result<ScrubFigures, GateFailure>, says: &str) {
        match result {
            Err(GateFailure::RuleFailed { broken, missing }) => {
                let only = matches!(broken.as_slice(), [only] if only.contains(says));
                assert!(
                    only && missing.is_empty(),
                    "{says:?}: {broken:?} {missing:?}"
                );
            }
            other => panic!("{says:?}: {other:?}"),
        }
    }

    /// `talk` with the first `from` of its `part`th piece as `to`: 0 is the boot, and N the output
    /// after command N.
    fn changed(talk: &Talk, part: usize, from: &str, to: &str) -> Talk {
        let Talk { serial, typed } = talk;
        let start = part.checked_sub(1).map_or(0, |at| typed[at]);
        let at = start + serial[start..].find(from).expect(from);
        let moved = |offset: &usize| match *offset > at {
            true => offset + to.len() - from.len(),
            false => *offset,
        };
        Talk {
            serial: [&serial[..at], to, &serial[at + from.len()..]].concat(),
            typed: typed.iter().map(moved).collect(),
        }
    }

    #[test]
    fn a_good_boot_passes_and_one_cut_off_anywhere_has_no_verdict() {
        for case in &CASES {
            let (steps, talk) = good(case);
            assert!(verdict(case, &steps, &talk, disk(1, "text")).is_ok());
            for end in 0..talk.serial.len() {
                let cut = Talk {
                    serial: talk.serial[..end].to_owned(),
                    typed: talk.typed.iter().copied().filter(|at| *at <= end).collect(),
                };
                let result = verdict(case, &steps, &cut, disk(0, "text"));
                let last = cut.serial.lines().last();
                assert!(
                    matches!(result, Err(GateFailure::NoVerdict { .. })),
                    "{} cut at {last:?}: {result:?}",
                    case.id
                );
            }
        }
    }

    #[test]
    fn each_wrong_line_breaks_its_own_rule() {
        let (steps, talk) = good(&CASES[0]);
        let with = |part, from: &str, to: &str| {
            verdict(
                &CASES[0],
                &steps,
                &changed(&talk, part, from, to),
                disk(1, "text"),
            )
        };
        let file = HOME_FILE.0;
        for (part, from, to, says) in [
            (1, "Receipts/", "receipts/", "\"ls\" was"),
            (
                1,
                "[CON ] pid=5:       35",
                "[CON ] pid=5: x\n[CON ] pid=5:       35",
                "\"ls\" was",
            ),
            (2, "second", "2nd", "\"cat letter.txt\" was"),
            (3, "A document", "a document", "Documents/plans.txt\" was"),
            (4, "allowed", "denied", "\"app list\" was"),
            (5, "parent=5", "parent=6", "start package"),
            (5, "grants=0x1", "grants=0x3", "start package"),
            (5, "Exited(0)", "Exited(1)", "start package"),
            (5, GREETING, "greeter: bye", "has not said"),
            (6, "command not found", "cannot start", "\"nosuch\" was"),
            (
                7,
                "nsh: rm: letter.txt: storage I/O error\n[CON ] pid=5: ",
                "",
                "\"rm ",
            ),
            (
                9,
                "storage I/O error",
                "no such file",
                "\"touch new.txt\" was",
            ),
            (
                10,
                "storage I/O error",
                "no such file",
                "\"echo x > new.txt\" was",
            ),
            (
                11,
                "storage I/O error",
                "no such file",
                "\"mv letter.txt moved.txt\" was",
            ),
            (
                12,
                "storage I/O error",
                "no such file",
                "\"cp letter.txt copy.txt\" was",
            ),
            (13, file, "other.txt!", "\"ls\" was"),
            (
                0,
                "[NSH ] ready home=on",
                "[NSH ] ready home=off",
                "the serial shell",
            ),
            (0, "running=4 down=1", "running=5 down=0", "down=1"),
            (
                1,
                "[CON ] ls\n",
                "[CON ] ls\n[FAIL] out of pages\n",
                "[FAIL]",
            ),
            (
                1,
                "[CON ] ls\n",
                "[CON ] ls\n[STOR] refusing data disk: x\n",
                "refusing",
            ),
            (
                1,
                "[CON ] ls\n",
                "[CON ] ls\n[SVC ] launch service=20736 pid=9\n",
                "launch",
            ),
            (
                1,
                "[CON ] ls\n",
                "[CON ] ls\n[CAP ] storage boot epoch reported epoch=1\n",
                "epoch",
            ),
        ] {
            breaks_only(with(part, from, to), says);
        }
        // A closed volume is a report of its own, and one report too many.
        let closed = "[CON ] ls\n[STOR] service report 11: closed\n";
        let result = with(1, "[CON ] ls\n", closed);
        assert!(matches!(result, Err(GateFailure::RuleFailed { .. })));

        let (steps, talk) = good(&CASES[1]);
        for (from, to, says) in [
            ("cannot start", "command not found", "\"greeter\" was"),
            ("StorageFailed(2)", "TimedOut", "package load failed"),
        ] {
            let talk = changed(&talk, 1, from, to);
            breaks_only(verdict(&CASES[1], &steps, &talk, disk(1, "text")), says);
        }
    }

    #[test]
    fn a_disk_that_was_changed_fails() {
        let (steps, talk) = good(&CASES[0]);
        let on = |after| verdict(&CASES[0], &steps, &talk, after);
        breaks_only(on(disk(1, "other")), "not those of before");
        let (figures, files) = disk(1, "text");
        let with = |figures| on((figures, files.clone()));
        let generation = figures.generation + 1;
        breaks_only(
            with(ScrubFigures {
                generation,
                ..figures
            }),
            "not one commit",
        );
        breaks_only(
            with(ScrubFigures {
                orphans: 1,
                ..figures
            }),
            "to clean up",
        );
        let unsound = judge(
            &CASES[0],
            &steps,
            &talk,
            &disk(0, "text"),
            &Err("leaked".to_owned()),
        );
        breaks_only(unsound, "not sound");
    }

    /// The guest's side of [`type_steps`]: answers each command with the next piece of `talk`, a byte
    /// a read.
    struct Typist<'a> {
        sender: mpsc::Sender<OutputEvent>,
        talk: &'a Talk,
        typed: Vec<u8>,
        /// The command that the port does not take.
        fails_at: Option<usize>,
    }

    fn send(sender: &mpsc::Sender<OutputEvent>, text: &str, received_at: Instant) {
        for byte in text.chars() {
            let chunk = OutputChunk {
                is_stderr: false,
                text: byte.to_string(),
                received_at,
            };
            sender.send(OutputEvent::Chunk(chunk)).unwrap();
        }
    }

    impl Write for Typist<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let number = self.typed.iter().filter(|byte| **byte == b'\r').count();
            if self.fails_at == Some(number) {
                return Err(std::io::ErrorKind::ConnectionReset.into());
            }
            self.typed.extend_from_slice(bytes);
            let Talk { serial, typed } = self.talk;
            let end = typed.get(number + 1).copied().unwrap_or(serial.len());
            send(&self.sender, &serial[typed[number]..end], Instant::now());
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// [`type_until_end`] on a port that does not fail.
    fn type_steps(
        events: &mpsc::Receiver<OutputEvent>,
        writer: &mut impl Write,
        steps: &[Step],
        deadline: Instant,
    ) -> Talk {
        let (talk, failed) = type_all(events, writer, steps, deadline);
        assert!(failed.is_none(), "{failed:?}");
        talk
    }

    fn type_all(
        events: &mpsc::Receiver<OutputEvent>,
        writer: &mut impl Write,
        steps: &[Step],
        deadline: Instant,
    ) -> (Talk, Option<std::io::Error>) {
        let mut talk = Talk {
            serial: String::new(),
            typed: Vec::new(),
        };
        let failed = type_until_end(events, writer, steps, deadline, &mut talk);
        (talk, failed)
    }

    /// Ends QEMU right behind the answer to the last command, which a reset loses and its log has.
    struct CrashingTypist<'a>(Typist<'a>, &'a str);

    impl Write for CrashingTypist<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let typed = &self.0.typed;
            let number = typed.iter().filter(|byte| **byte == b'\r').count();
            let Talk { serial, typed } = self.0.talk;
            if number + 1 < typed.len() {
                return self.0.write(bytes);
            }
            let lost = format!("{}{}", self.1, &serial[typed[number]..]);
            spawn_output_reader(reset_port("", Some(&lost)), false, self.0.sender.clone());
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_boot_whose_last_answer_was_recovered_fails_every_time() {
        let noise = "x\n".repeat(4096);
        for case in &CASES {
            let (steps, talk) = good(case);
            for run in 0..40 {
                let (sender, events) = mpsc::channel();
                send(&sender, &talk.serial[..talk.typed[0]], Instant::now());
                let typist = Typist {
                    sender,
                    talk: &talk,
                    typed: Vec::new(),
                    fails_at: None,
                };
                let mut typist = CrashingTypist(typist, ["", &noise][run % 2]);
                let deadline = Instant::now() + BOOT_TIMEOUT;
                let (got, failed) = type_all(&events, &mut typist, &steps, deadline);
                let judged = verdict(case, &steps, &got, disk(1, "text"));
                // All of it is there to be judged, and nothing but the port is wrong.
                let failed = failed.map(|error| error.to_string());
                breaks_only(with_port(judged, failed), "connection was reset");
            }
        }
    }

    /// [`type_steps`] with a guest that prints `talk`, its boot read at `booted_at`.
    fn typed(
        steps: &[Step],
        talk: &Talk,
        fails_at: Option<usize>,
        booted_at: Instant,
        deadline: Instant,
    ) -> (Talk, String) {
        let (sender, events) = mpsc::channel();
        send(&sender, &talk.serial[..talk.typed[0]], booted_at);
        let mut typist = Typist {
            sender,
            talk,
            typed: Vec::new(),
            fails_at,
        };
        let got = type_steps(&events, &mut typist, steps, deadline);
        (got, String::from_utf8(typist.typed).unwrap())
    }

    #[test]
    fn each_command_is_typed_once_the_one_before_it_is_answered() {
        for case in &CASES {
            let (steps, talk) = good(case);
            let now = Instant::now();
            let (got, commands) = typed(&steps, &talk, None, now, now + BOOT_TIMEOUT);
            assert_eq!(got.serial, talk.serial);
            let wanted: String = steps.iter().map(|s| format!("{}\r", s.command)).collect();
            assert_eq!(commands, wanted);
            assert!(verdict(case, &steps, &got, disk(1, "text")).is_ok());
        }
    }

    #[test]
    fn a_port_that_takes_no_more_leaves_the_text_and_names_the_command() {
        let (steps, talk) = good(&CASES[0]);
        let now = Instant::now();
        let (got, _) = typed(&steps, &talk, Some(3), now, now + BOOT_TIMEOUT);
        assert!(got.serial.contains("A document in Documents."));
        match verdict(&CASES[0], &steps, &got, disk(1, "text")) {
            Err(GateFailure::NoVerdict { missing }) => {
                let named = |what: &String| what.contains("the answer to \"app list\"");
                assert!(missing.iter().any(named), "{missing:?}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn output_read_at_the_deadline_does_not_count_and_nothing_is_typed_after_it() {
        let (steps, talk) = good(&CASES[0]);
        let now = Instant::now();
        let soon = now + Duration::from_millis(100);
        let (got, commands) = typed(&steps, &talk, None, soon, soon);
        assert_eq!((got.serial.as_str(), commands.as_str()), ("", ""));
        // The system was ready in time, but the limit is over when that is seen.
        let deadline = now + Duration::from_millis(1);
        while Instant::now() < deadline {
            thread::sleep(Duration::from_millis(1));
        }
        let (got, commands) = typed(&steps, &talk, None, now, deadline);
        assert_eq!((got.typed.len(), commands.as_str()), (0, ""));
    }

    /// The command is typed, and so the deadline looked at, before all that is queued was taken.
    #[test]
    fn a_guest_that_never_stops_printing_does_not_hold_a_turn() {
        let (sender, events) = mpsc::channel();
        let now = Instant::now();
        let noise = "x".repeat(1024);
        for text in std::iter::once(SYSTEM_IDLE).chain((0..256).map(|_| noise.as_str())) {
            let chunk = OutputChunk {
                is_stderr: false,
                text: text.to_owned(),
                received_at: now,
            };
            sender.send(OutputEvent::Chunk(chunk)).unwrap();
        }
        drop(sender);
        let steps = [step("ls", "")];
        let talk = type_steps(&events, &mut Vec::new(), &steps, now + BOOT_TIMEOUT);
        assert_eq!(talk.serial.len(), SYSTEM_IDLE.len() + 256 * 1024);
        assert!(talk.typed[0] < 2 * MAX_RECEIVE_BYTES, "{:?}", talk.typed);
    }

    /// Answers the first command in two reads, and the first one fills a turn.
    struct SplitPrompt(Option<mpsc::Sender<OutputEvent>>);

    impl Write for SplitPrompt {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if let Some(sender) = self.0.take() {
                let noise = "x".repeat(MAX_RECEIVE_BYTES);
                for text in [
                    format!("[CON ] ls\n{noise}\n[CON ] pid=5: $"),
                    " ".to_owned(),
                ] {
                    let chunk = OutputChunk {
                        is_stderr: false,
                        text,
                        received_at: Instant::now(),
                    };
                    sender.send(OutputEvent::Chunk(chunk)).unwrap();
                }
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_prompt_split_between_two_turns_is_seen() {
        let (sender, events) = mpsc::channel();
        let now = Instant::now();
        send(&sender, SYSTEM_IDLE, now);
        let steps = [step("ls", ""), step("nosuch", "")];
        let mut port = SplitPrompt(Some(sender));
        let talk = type_steps(&events, &mut port, &steps, now + BOOT_TIMEOUT);
        assert_eq!(talk.typed.len(), 2, "the second command was not typed");
    }

    #[test]
    fn the_logs_of_an_earlier_run_are_removed() {
        let folder = std::env::temp_dir().join(format!("slatefs-programs-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        remove_logs(&folder).unwrap();
        fs::write(folder.join(CASES[0].log), "old").unwrap();
        remove_logs(&folder).unwrap();
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 0);
        fs::remove_dir(&folder).unwrap();
    }

    #[test]
    fn the_app_says_what_the_lane_looks_for() {
        let source = include_str!("../../../programs/src/greeter.rs");
        for text in [GREETING, NETWORK_REFUSED] {
            assert!(source.contains(&format!("{text:?};")), "{text}");
        }
    }
}
