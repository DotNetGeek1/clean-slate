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
use crate::serial_input_lane::accept_serial;
use crate::slatefs_disks::{
    contents, programs_disk, Entry, ProgramsDisk, DOCUMENT, HOME_FILE, HOME_FOLDER,
};
use crate::system_shell::{check_native_boot, prompt_after};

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
               no change gets through",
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
    let talk = talk?;
    let transcript = folder.join(case.log);
    fs::write(&transcript, &talk.serial)?;
    let after = look(fs::read(disk)?, &roots);
    let figures = judge(case, &steps, &talk, &before, &after)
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

/// Runs QEMU and types each command once the system, or the command before it, is done. Ends after
/// the last answer, when [`BOOT_TIMEOUT`] is over, or when the serial port gives nothing more.
fn converse(
    qemu: &mut Command,
    listener: &TcpListener,
    steps: &[Step],
) -> Result<Talk, XtaskError> {
    let deadline = Instant::now() + BOOT_TIMEOUT;
    qemu.stdin(Stdio::null()).stdout(Stdio::null());
    let mut child = ReapOnDrop(qemu.spawn()?);
    let stream = accept_serial(listener, &mut child, deadline)?;
    let mut writer = stream.try_clone()?;
    let (sender, events) = mpsc::channel();
    let reader = spawn_output_reader(stream, false, sender);
    let mut talk = Talk {
        serial: String::new(),
        typed: Vec::new(),
    };
    let mut scanned = 0;
    loop {
        let ready = match talk.typed.last() {
            None => {
                let from = rescan_from(&talk.serial, scanned, SYSTEM_IDLE.len());
                scanned = talk.serial.len();
                talk.serial[from..].contains(SYSTEM_IDLE)
            }
            Some(at) => answer(&talk.serial[*at..], &steps[talk.typed.len() - 1]).is_some(),
        };
        if ready {
            let Some(next) = steps.get(talk.typed.len()) else {
                break;
            };
            talk.typed.push(talk.serial.len());
            writer.write_all(format!("{}\r", next.command).as_bytes())?;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        let Ok(event) = events.recv_timeout(left) else {
            break;
        };
        // All that is there at once: the reader may hand over a byte at a time.
        for event in std::iter::once(event).chain(events.try_iter()) {
            match event {
                OutputEvent::Chunk(chunk) => push_echoed(&chunk, &mut talk.serial),
                OutputEvent::ReadError(error) => eprintln!("the serial port: {error}"),
                OutputEvent::Finished | OutputEvent::DriverWake => {}
            }
        }
    }
    child.kill()?;
    child.wait()?;
    join_output_reader(reader);
    Ok(talk)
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
    let mut boot = Boot {
        expect: Expect::Served,
        serial,
        whole: answers.len() == steps.len(),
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
    use crate::system_shell::expected_native_authority;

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
            for (end, _) in talk.serial.match_indices('\n') {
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
            (11, file, "other.txt!", "\"ls\" was"),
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

    #[test]
    fn the_app_says_what_the_lane_looks_for() {
        let source = include_str!("../../../programs/src/greeter.rs");
        for text in [GREETING, NETWORK_REFUSED] {
            assert!(source.contains(&format!("{text:?};")), "{text}");
        }
    }
}
